/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.pinot.plugin.auth.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.annotation.Nullable;
import org.apache.pinot.plugin.auth.spi.AccessToken;
import org.apache.pinot.plugin.auth.spi.AuthMetrics;
import org.apache.pinot.plugin.auth.spi.OAuthTokenSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// Keeps a token of an [OAuthTokenSource] for Pinot's own calls: fetched once, refreshed when 80 % of its lifetime
/// has passed, with at most one fetch in flight. A failed refresh is retried with back-off, and the last token is kept
/// while it is still valid, so a short outage of the token endpoint does not stop ingestion or segment management.
///
/// With a [RefreshScheduler] ([#start()]), the token is also fetched when the process starts and refreshed ahead of
/// expiry in the background, so a process that makes no calls for a while (or has made none since it started) still
/// holds a valid token when the token endpoint goes down. Without one, tokens are fetched on demand only.
///
/// A token whose lifetime is shorter than [#SHORTEST_USABLE_LIFETIME] (zero or negative included, e.g.
/// `expires_in: 0`, or a clock far off) is refreshed no sooner than [#MIN_REFRESH_INTERVAL] after it was fetched:
/// refreshing at 80 % of such a lifetime would call the token endpoint in a tight loop, from the background refresh and
/// on every call. Such a token is kept and used until then (a warning is logged once), even past its expiry; a peer
/// that rejects it makes the next call fetch a new one ([#invalidate()]). Any other token is refreshed at 80 % of its
/// lifetime, so it is never used after it expires, however short its lifetime.
/// Thread-safe.
final class CachingTokenSource {
  /// Runs a refresh after a delay; the returned future cancels it.
  interface RefreshScheduler {
    Future<?> schedule(Runnable task, long delayMs);
  }

  private static final Logger LOGGER = LoggerFactory.getLogger(CachingTokenSource.class);
  static final double REFRESH_AT = 0.8;
  static final int ATTEMPTS = 3;
  /// A token rejected sooner than this after it was fetched is not dropped: a fresh token being refused points to a
  /// configuration problem that a new token would not fix, and dropping it would flood the token endpoint.
  static final Duration MIN_AGE_TO_DROP = Duration.ofSeconds(10);
  /// Back-off of background refreshes after a failure: doubles from the first value up to the second.
  static final Duration BACKGROUND_RETRY_MIN = Duration.ofSeconds(1);
  static final Duration BACKGROUND_RETRY_MAX = Duration.ofSeconds(30);
  /// Shortest time between a fetch and the next refresh, for a token whose lifetime is too short to be refreshed at
  /// 80 % of it ([#SHORTEST_USABLE_LIFETIME]).
  static final Duration MIN_REFRESH_INTERVAL = Duration.ofSeconds(30);
  /// Tokens with a shorter lifetime are refreshed every [#MIN_REFRESH_INTERVAL] instead of at 80 % of their lifetime.
  static final Duration SHORTEST_USABLE_LIFETIME = Duration.ofSeconds(2);

  private final String _name;
  private final OAuthTokenSource _source;
  private final Clock _clock;
  private final long _initialBackoffMs;

  @Nullable
  private volatile AccessToken _token;
  private volatile Instant _refreshAt = Instant.MIN;
  private volatile Instant _fetchedAt = Instant.MIN;
  private final AtomicBoolean _refreshing = new AtomicBoolean();
  @Nullable
  private final RefreshScheduler _scheduler;
  @Nullable
  private Future<?> _nextRefresh;
  private Duration _backgroundRetry = BACKGROUND_RETRY_MIN;
  private boolean _closed;
  private final AtomicBoolean _warnedShortLifetime = new AtomicBoolean();

  CachingTokenSource(String name, OAuthTokenSource source, Clock clock, long initialBackoffMs) {
    this(name, source, clock, initialBackoffMs, null);
  }

  CachingTokenSource(String name, OAuthTokenSource source, Clock clock, long initialBackoffMs,
      @Nullable RefreshScheduler scheduler) {
    _name = name;
    _source = source;
    _clock = clock;
    _initialBackoffMs = initialBackoffMs;
    _scheduler = scheduler;
  }

  /// Fetches the first token in the background, without delaying or failing the caller (e.g. when the token endpoint
  /// is down while Pinot starts: the first call then fetches on demand). No-op without a scheduler.
  void start() {
    scheduleRefresh(Duration.ZERO);
  }

  /// Stops background refreshes and closes the token source (releasing its class loader, if it has its own).
  void close() {
    synchronized (this) {
      if (_closed) {
        return;
      }
      _closed = true;
      if (_nextRefresh != null) {
        _nextRefresh.cancel(false);
        _nextRefresh = null;
      }
    }
    try {
      _source.close();
    } catch (RuntimeException e) {
      LOGGER.warn("Token source {}: failed to close", _name, e);
    }
  }

  /// @return a valid token
  /// @throws IllegalStateException when no valid token can be obtained
  String get() {
    AccessToken token = _token;
    Instant now = _clock.instant();
    if (token != null && now.isBefore(_refreshAt)) {
      return token.getToken();
    }
    if (token != null && now.isBefore(token.getExpiresAt())) {
      // Due for refresh but still valid: one caller refreshes, the others keep using the current token
      if (_refreshing.compareAndSet(false, true)) {
        try {
          return refresh(token);
        } finally {
          _refreshing.set(false);
        }
      }
      return token.getToken();
    }
    // No valid token: callers wait for one fetch
    synchronized (this) {
      token = _token;
      if (token != null && _clock.instant().isBefore(_refreshAt)) {
        return token.getToken();
      }
      return refresh(token);
    }
  }

  /// Drops the current token after a peer rejected it (e.g. the provider revoked it), so the next caller fetches a
  /// new one.
  ///
  /// @return `true` if the next call will fetch a new token; `false` if the token was fetched too recently to be
  ///     replaced
  synchronized boolean invalidate() {
    if (_token == null) {
      return true;
    }
    if (_clock.instant().isBefore(_fetchedAt.plus(MIN_AGE_TO_DROP))) {
      LOGGER.warn("Token source {}: a token fetched less than {} s ago was rejected; not fetching another", _name,
          MIN_AGE_TO_DROP.getSeconds());
      return false;
    }
    LOGGER.info("Token source {}: current token rejected by a peer, fetching a new one", _name);
    _token = null;
    _refreshAt = Instant.MIN;
    return true;
  }

  private String refresh(@Nullable AccessToken current) {
    Instant now = _clock.instant();
    try {
      AccessToken fresh = fetchWithRetry();
      store(fresh, now);
      return fresh.getToken();
    } catch (RuntimeException e) {
      AuthMetrics.mark("oauth2.outbound." + _name + ".refreshFailures");
      if (current != null && _clock.instant().isBefore(current.getExpiresAt())) {
        LOGGER.warn("Token source {}: refresh failed, using the current token until it expires at {}: {}", _name,
            current.getExpiresAt(), e.toString());
        return current.getToken();
      }
      throw new IllegalStateException("Token source " + _name + ": no valid token for Pinot's own calls", e);
    }
  }

  private void store(AccessToken fresh, Instant fetchedAt) {
    Duration lifetime = Duration.between(fetchedAt, fresh.getExpiresAt());
    Instant refreshAt;
    if (lifetime.compareTo(SHORTEST_USABLE_LIFETIME) < 0) {
      // Too short (or no) lifetime: refreshing at 80 % of it would call the token endpoint in a loop
      if (_warnedShortLifetime.compareAndSet(false, true)) {
        LOGGER.warn("Token source {}: the token endpoint returned a token with a lifetime of {} ms (expires at {}); "
            + "using it and refreshing at most every {} s. Check the provider's token lifetime and this host's clock",
            _name, lifetime.toMillis(), fresh.getExpiresAt(), MIN_REFRESH_INTERVAL.getSeconds());
      }
      refreshAt = fetchedAt.plus(MIN_REFRESH_INTERVAL);
    } else {
      // Before expiry, however short the lifetime: a token must not be used after it expires
      refreshAt = fetchedAt.plusMillis((long) (lifetime.toMillis() * REFRESH_AT));
    }
    _refreshAt = refreshAt;
    _fetchedAt = fetchedAt;
    _token = fresh;
    AuthMetrics.mark("oauth2.outbound." + _name + ".refreshes");
    synchronized (this) {
      _backgroundRetry = BACKGROUND_RETRY_MIN;
    }
    scheduleRefresh(Duration.between(_clock.instant(), _refreshAt));
  }

  /// Background refresh: replaces the token when it is due, or retries with back-off after a failure. Never throws;
  /// the current token stays in use while it is valid. Coordinates with [#get()] the same way callers do, so a
  /// background fetch and a caller's fetch do not both go to the token endpoint.
  void refreshInBackground() {
    AccessToken token = _token;
    Instant now = _clock.instant();
    if (token != null && now.isBefore(_refreshAt)) {
      scheduleRefresh(Duration.between(now, _refreshAt));  // refreshed on demand meanwhile
      return;
    }
    if (token != null && now.isBefore(token.getExpiresAt())) {
      if (!_refreshing.compareAndSet(false, true)) {
        return;  // a caller is refreshing; a successful refresh schedules the next one
      }
      try {
        fetchInBackground(now);
      } finally {
        _refreshing.set(false);
      }
      return;
    }
    synchronized (this) {
      token = _token;
      now = _clock.instant();
      if (token != null && now.isBefore(_refreshAt)) {
        scheduleRefresh(Duration.between(now, _refreshAt));
        return;
      }
      fetchInBackground(now);
    }
  }

  private void fetchInBackground(Instant now) {
    try {
      store(fetchWithRetry(), now);
    } catch (RuntimeException e) {
      AuthMetrics.mark("oauth2.outbound." + _name + ".refreshFailures");
      Duration retry;
      synchronized (this) {
        retry = _backgroundRetry;
        Duration doubled = retry.multipliedBy(2);
        _backgroundRetry = doubled.compareTo(BACKGROUND_RETRY_MAX) > 0 ? BACKGROUND_RETRY_MAX : doubled;
      }
      AccessToken current = _token;
      LOGGER.warn("Token source {}: background refresh failed, retrying in {} s ({}): {}", _name, retry.getSeconds(),
          current != null && _clock.instant().isBefore(current.getExpiresAt())
              ? "the current token is valid until " + current.getExpiresAt() : "no valid token", e.toString());
      scheduleRefresh(retry);
    }
  }

  private synchronized void scheduleRefresh(Duration delay) {
    if (_scheduler == null || _closed) {
      return;
    }
    if (_nextRefresh != null) {
      _nextRefresh.cancel(false);
    }
    _nextRefresh = _scheduler.schedule(this::refreshInBackground, Math.max(0, delay.toMillis()));
  }

  private AccessToken fetchWithRetry() {
    RuntimeException last = null;
    long backoffMs = _initialBackoffMs;
    for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
      try {
        return _source.fetch();
      } catch (RuntimeException e) {
        last = e;
        if (attempt < ATTEMPTS) {
          try {
            Thread.sleep(backoffMs);
          } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            break;
          }
          backoffMs *= 2;
        }
      }
    }
    throw last;
  }
}
