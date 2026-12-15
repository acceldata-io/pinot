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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import javax.annotation.Nullable;
import org.apache.pinot.plugin.auth.spi.AuthMethod;
import org.apache.pinot.plugin.auth.spi.AuthMetrics;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.OAuthTokenHandler;
import org.apache.pinot.plugin.auth.spi.TokenIdentity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// Wraps every token handler so that no handler can let a request through by failing: a handler exception or error,
/// or a call that exceeds `timeout.ms`, becomes a rejection (HTTP 401), never an accepted token. Optionally caches
/// accepted results by token hash for `cache.ttl.seconds`, never beyond the token's expiry; the cache is lock-free so
/// that concurrent requests do not queue on it. A token is checked by one call at a time, with this cache on and always
/// for handlers that call the provider (introspection and http cache by themselves): requests that arrive while a call
/// for the same token is running wait for that call's answer instead of calling the provider themselves, so an
/// expiring cache entry does not send every concurrent request to the identity provider at once.
/// Calls run with the handler's own class loader as context class loader.
///
/// A handler that only computes locally (`inline`, e.g. a JWT signature check against an already fetched key set) runs
/// on the caller's thread: a hand-off to another thread would only add a context switch, and its remote calls (key set
/// fetches) have their own connect and read timeouts. Every other handler runs on the guard's executor under
/// `timeout.ms`. The executor is bounded: a call it refuses because all its threads are busy is refused as
/// "Identity provider unavailable", never accepted.
///
/// Metrics (`pinot.auth.oauth2.handler.<name>.*`): `accepted` / `rejected` / `unavailable` count calls of the handler
/// itself, `cacheHits` the requests answered from the cache or from a call already running for the same token, so the
/// requests a handler accepted are `accepted + cacheHits`. Thread-safe.
final class GuardedHandler {
  private static final Logger LOGGER = LoggerFactory.getLogger(GuardedHandler.class);
  private static final int MAX_CACHE_ENTRIES = 10_000;
  private static final long EXPIRY_SKEW_SECONDS = 60;
  private static final long BUSY_WARNING_INTERVAL_MS = 10_000;

  private final String _name;
  private final OAuthTokenHandler _handler;
  private final ClassLoader _classLoader;
  private final ExecutorService _executor;
  private final long _timeoutMs;
  private final long _cacheTtlMs;
  private final String _metrics;
  private final String _challenge =
      AuthenticationException.challengeFor(AuthMethod.OAUTH2) + ", error=\"invalid_token\"";
  private final boolean _inline;
  private final ConcurrentHashMap<String, CachedIdentity> _cache = new ConcurrentHashMap<>();
  private final AtomicLong _lastBusyWarningMs = new AtomicLong();
  // Calls running now, by token hash: the first request that misses the cache runs the call, the others wait for it
  private final ConcurrentHashMap<String, CompletableFuture<TokenIdentity>> _inFlight = new ConcurrentHashMap<>();

  private static final class CachedIdentity {
    final TokenIdentity _identity;
    final long _validUntilMs;

    CachedIdentity(TokenIdentity identity, long validUntilMs) {
      _identity = identity;
      _validUntilMs = validUntilMs;
    }
  }

  GuardedHandler(String name, OAuthTokenHandler handler, ClassLoader classLoader, ExecutorService executor,
      long timeoutMs, long cacheTtlMs) {
    this(name, handler, classLoader, executor, timeoutMs, cacheTtlMs, false);
  }

  GuardedHandler(String name, OAuthTokenHandler handler, ClassLoader classLoader, ExecutorService executor,
      long timeoutMs, long cacheTtlMs, boolean inline) {
    _name = name;
    _metrics = AuthMetrics.handler(name);
    _handler = handler;
    _classLoader = classLoader;
    _executor = executor;
    _timeoutMs = timeoutMs;
    _cacheTtlMs = cacheTtlMs;
    _inline = inline;
  }

  String getName() {
    return _name;
  }

  /// Whether a refusal from [#validate] is a failure to check the token (the provider unavailable or timing out, a
  /// handler error, an interrupted call) rather than the handler rejecting it. A failure says nothing about the token.
  static boolean isFailure(AuthenticationException e) {
    String message = e.getMessage();
    return message != null && (message.startsWith("Identity provider unavailable")
        || message.startsWith("Identity provider timeout") || message.startsWith("Token handler error")
        || message.startsWith("Interrupted while checking the token"));
  }

  /// @return the identity, or `null` when the handler does not recognise the token
  /// @throws AuthenticationException when the token is rejected, the handler fails or it times out
  @Nullable
  TokenIdentity validate(String token) {
    // Calls are shared per token whenever the handler may call the provider: with this cache on, and for remote
    // handlers that cache by themselves (introspection, http), whose own caches expire the same way
    String key = _cacheTtlMs > 0 || !_inline ? hash(token) : null;
    long now = System.currentTimeMillis();
    if (key != null && _cacheTtlMs > 0) {
      CachedIdentity cached = _cache.get(key);
      if (cached != null) {
        if (cached._validUntilMs > now) {
          AuthMetrics.mark(_metrics + "cacheHits");
          return cached._identity;
        }
        _cache.remove(key, cached);
      }
    }
    TokenIdentity identity = key != null ? callOnce(key, token, now) : measuredCall(token);
    // Safety net for custom handlers that return an identity long past its expiry; the clock skew matches the jwt
    // handler's default so a token accepted within the skew is not rejected here
    if (identity != null
        && identity.getExpiresAt().plusSeconds(EXPIRY_SKEW_SECONDS).isBefore(Instant.ofEpochMilli(now))) {
      throw new AuthenticationException("Invalid token (" + _name + "): expired", _challenge);
    }
    return identity;
  }

  /// Runs one handler call per token at a time. The request that registers the call runs it, caches an accepted result
  /// and only then deregisters, so a later request finds the cache; requests that arrive meanwhile wait for the same
  /// answer. A rejection, failure or timeout reaches every waiting request as a rejection and is not cached.
  @Nullable
  private TokenIdentity callOnce(String key, String token, long now) {
    CompletableFuture<TokenIdentity> mine = new CompletableFuture<>();
    CompletableFuture<TokenIdentity> running = _inFlight.putIfAbsent(key, mine);
    if (running != null) {
      return awaitRunningCall(running);
    }
    try {
      TokenIdentity identity = measuredCall(token);
      if (identity != null && _cacheTtlMs > 0) {
        long until = Math.min(now + _cacheTtlMs, identity.getExpiresAt().toEpochMilli());
        if (until > now) {
          if (_cache.size() >= MAX_CACHE_ENTRIES) {
            evict(now);
          }
          _cache.put(key, new CachedIdentity(identity, until));
        }
      }
      mine.complete(identity);
      return identity;
    } catch (RuntimeException | Error e) {
      mine.completeExceptionally(e);
      throw e;
    } finally {
      _inFlight.remove(key, mine);
    }
  }

  /// Waits for the call another request is running for the same token. A guarded call ends within `timeout.ms`, so the
  /// wait is bounded a little beyond it; an inline call is bounded by the handler's own connect and read timeouts.
  @Nullable
  private TokenIdentity awaitRunningCall(CompletableFuture<TokenIdentity> running) {
    try {
      TokenIdentity identity = _inline ? running.get() : running.get(_timeoutMs + 1000, TimeUnit.MILLISECONDS);
      if (identity != null) {
        AuthMetrics.mark(_metrics + "cacheHits");
      }
      return identity;
    } catch (TimeoutException e) {
      throw new AuthenticationException("Identity provider timeout (" + _name + ")", _challenge);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new AuthenticationException("Interrupted while checking the token (" + _name + ")", _challenge);
    } catch (ExecutionException e) {
      Throwable cause = e.getCause();
      if (cause instanceof AuthenticationException) {
        throw (AuthenticationException) cause;
      }
      // Any other failure of the shared call is a rejection, never a pass
      throw new AuthenticationException("Token handler error (" + _name + ")", _challenge);
    }
  }

  /// Calls the handler and records the outcome: accepted, rejected, or unavailable (provider failure or timeout).
  @Nullable
  private TokenIdentity measuredCall(String token) {
    long start = System.nanoTime();
    try {
      TokenIdentity identity = call(token);
      if (identity != null) {
        AuthMetrics.mark(_metrics + "accepted");
      }
      return identity;
    } catch (AuthenticationException e) {
      String message = e.getMessage();
      boolean unavailable = message != null
          && (message.startsWith("Identity provider unavailable") || message.startsWith("Identity provider timeout"));
      AuthMetrics.mark(_metrics + (unavailable ? "unavailable" : "rejected"));
      throw e;
    } finally {
      AuthMetrics.time(_metrics + "providerLatencyMs", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
    }
  }

  /// Bounds the cache: drops expired entries, and everything when it is still full (entries are re-validated on use).
  private void evict(long now) {
    _cache.entrySet().removeIf(e -> e.getValue()._validUntilMs <= now);
    if (_cache.size() >= MAX_CACHE_ENTRIES) {
      _cache.clear();
    }
  }

  @Nullable
  private TokenIdentity call(String token) {
    if (_inline) {
      return callInline(token);
    }
    Future<TokenIdentity> result;
    try {
      result = _executor.submit(() -> {
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        thread.setContextClassLoader(_classLoader);
        try {
          return _handler.validate(token);
        } finally {
          thread.setContextClassLoader(previous);
        }
      });
    } catch (RejectedExecutionException e) {
      long now = System.currentTimeMillis();
      long last = _lastBusyWarningMs.get();
      if (now - last >= BUSY_WARNING_INTERVAL_MS && _lastBusyWarningMs.compareAndSet(last, now)) {
        LOGGER.warn("Token handler {}: every handler thread is busy (pinot.auth.oauth2.handler.threads.max); "
            + "refusing tokens until a thread is free", _name);
      }
      throw new AuthenticationException("Identity provider unavailable for " + _name + ": no free handler thread",
          _challenge);
    }
    try {
      return result.get(_timeoutMs, TimeUnit.MILLISECONDS);
    } catch (TimeoutException e) {
      result.cancel(true);
      throw new AuthenticationException("Identity provider timeout (" + _name + ")", _challenge);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new AuthenticationException("Interrupted while checking the token (" + _name + ")", _challenge);
    } catch (ExecutionException e) {
      Throwable cause = e.getCause();
      if (cause instanceof AuthenticationException) {
        throw (AuthenticationException) cause;
      }
      // Any other failure of a handler is a rejection, never a pass
      LOGGER.warn("Token handler {} failed; rejecting the request", _name, cause);
      throw new AuthenticationException("Token handler error (" + _name + ")", _challenge);
    }
  }

  /// The same guarantees as the executor path, on the caller's thread: any failure other than a rejection is a
  /// rejection, never a pass.
  @Nullable
  private TokenIdentity callInline(String token) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    thread.setContextClassLoader(_classLoader);
    try {
      return _handler.validate(token);
    } catch (AuthenticationException e) {
      throw e;
    } catch (RuntimeException | LinkageError e) {
      LOGGER.warn("Token handler {} failed; rejecting the request", _name, e);
      throw new AuthenticationException("Token handler error (" + _name + ")", _challenge);
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  /// Handler calls currently running (for tests)
  int runningCalls() {
    return _inFlight.size();
  }

  /// Accepted results currently cached (for tests)
  int cachedResults() {
    return _cache.size();
  }

  void close() {
    try {
      _handler.close();
    } catch (Exception e) {
      LOGGER.warn("Failed to close token handler {}", _name, e);
    }
  }

  static String hash(String token) {
    try {
      return Base64.getEncoder().encodeToString(
          MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
