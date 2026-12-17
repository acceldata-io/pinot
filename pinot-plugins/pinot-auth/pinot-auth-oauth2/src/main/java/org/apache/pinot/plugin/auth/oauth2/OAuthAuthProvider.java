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

import java.io.File;
import java.io.IOException;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.annotation.Nullable;
import org.apache.pinot.common.auth.AuthConfig;
import org.apache.pinot.plugin.auth.spi.AccessToken;
import org.apache.pinot.plugin.auth.spi.HandlerContext;
import org.apache.pinot.plugin.auth.spi.OAuthTokenSource;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.spi.auth.AuthProvider;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// [AuthProvider] for Pinot's own calls between components on an OAuth 2.0 cluster: every outbound request carries
/// `Authorization: Bearer <token>`, with a token kept fresh by [CachingTokenSource]. Configure it in each outbound
/// namespace (`controller.broker.auth`, `controller.server.admin.auth`, `pinot.controller.segment.fetcher.auth`,
/// `pinot.broker.server.admin.auth`, `pinot.server.segment.fetcher.auth`, `pinot.server.segment.uploader.auth`,
/// `pinot.server.instance.auth`, `task.auth`, `pinot.minion.segment.fetcher.auth`):
/// ```
/// <namespace>.provider.class=org.apache.pinot.plugin.auth.oauth2.OAuthAuthProvider
/// <namespace>.source=client_credentials
/// <namespace>.token.url=https://idp.example.com/oauth2/token
/// <namespace>.client.id=pinot-service
/// <namespace>.client.secret=${PINOT_OAUTH_CLIENT_SECRET}
/// ```
/// - `source`: `client_credentials` (default, see [ClientCredentialsTokenSource]), `google_service_account` (see
///   [GoogleServiceAccountTokenSource]), `http` (see [HttpTokenSource]) or `java` (`class`, `jar.dir`: an
///   [OAuthTokenSource] from its own jars, loaded like a custom token handler)
/// - `allow.insecure` (default false): token endpoint and discovery URLs must be https; `true` also allows plain http,
///   logged as a warning at start, for a test token endpoint only
/// - secrets: a source's secret alias (e.g. `client.secret`) is read from the namespace setting of that name, whose
///   value deployments inject with Pinot's dynamic configuration rather than writing it to disk
///
/// Providers with the same settings share one token per process, so a process makes one token request per refresh.
/// The token is fetched when the first such provider is created and refreshed ahead of expiry by one background thread
/// per process, so Pinot's own calls keep a valid token through an outage of the token endpoint shorter than the
/// remaining lifetime, even in a process that has been idle.
///
/// A shared token source lives as long as a provider uses it: providers are counted, and once the last provider with
/// those settings has been garbage collected (e.g. after the settings changed: a rotated secret, the `authConfig` of a
/// finished ingestion job), the source is closed [#RELEASE_DELAY_MS] later unless a provider with the same settings
/// was created meanwhile. Closing stops its background refresh and releases its resources (class loader of a `java`
/// source). The delay keeps the token of callers that build a provider for each call.
/// Thread-safe.
public class OAuthAuthProvider implements AuthProvider {
  private static final Logger LOGGER = LoggerFactory.getLogger(OAuthAuthProvider.class);
  /// Shared token sources by settings; guarded by itself.
  private static final Map<Map<String, String>, SharedSource> SOURCES = new HashMap<>();
  private static final Cleaner CLEANER = Cleaner.create(runnable -> {
    Thread thread = new Thread(runnable, "pinot-oauth2-provider-cleaner");
    thread.setDaemon(true);
    return thread;
  });
  static final long INITIAL_BACKOFF_MS = 200;
  /// Time between the last provider of a token source being garbage collected and the source being closed.
  static final long RELEASE_DELAY_MS = TimeUnit.MINUTES.toMillis(10);
  /// [#RELEASE_DELAY_MS], changed by tests only.
  static volatile long _releaseDelayMs = RELEASE_DELAY_MS;
  @Nullable
  private static ScheduledThreadPoolExecutor _refresher;

  private final SharedSource _shared;

  /// A token source shared by the providers with the same settings, with the number of live providers using it.
  private static final class SharedSource {
    final Map<String, String> _settings;
    final CachingTokenSource _cache;
    final String _name;
    /// Live providers using this source; guarded by [#SOURCES].
    int _users;

    SharedSource(Map<String, String> settings, CachingTokenSource cache, String name) {
      _settings = settings;
      _cache = cache;
      _name = name;
    }
  }

  /// Runs when a provider has been garbage collected. Holds the shared source, never the provider.
  private static final class Release implements Runnable {
    private final SharedSource _shared;

    Release(SharedSource shared) {
      _shared = shared;
    }

    @Override
    public void run() {
      release(_shared);
    }
  }

  public OAuthAuthProvider(AuthConfig authConfig) {
    Map<String, String> settings = new TreeMap<>();
    authConfig.getProperties().forEach((key, value) -> {
      if (!AuthConfig.PROVIDER_CLASS.equals(key) && value != null) {
        settings.put(key, value.toString());
      }
    });
    _shared = acquire(settings);
    CLEANER.register(this, new Release(_shared));
  }

  @Override
  public Map<String, Object> getRequestHeaders() {
    Map<String, Object> headers = new HashMap<>();
    headers.put("Authorization", getTaskToken());
    return headers;
  }

  @Override
  public String getTaskToken() {
    try {
      return "Bearer " + _shared._cache.get();
    } finally {
      // The source must not be released while this provider is still using it
      Reference.reachabilityFence(this);
    }
  }

  /// The token was rejected by a peer (e.g. revoked at the provider): fetch a new one for the next request.
  @Override
  public boolean onUnauthorized() {
    try {
      return _shared._cache.invalidate();
    } finally {
      Reference.reachabilityFence(this);
    }
  }

  /// The shared source for these settings, created and started if there is none, counted as used by one more
  /// provider. The source is created outside the lock (it may call the provider for discovery); when two callers
  /// create one for the same settings at once, the second closes its own, which never fetched a token.
  private static SharedSource acquire(Map<String, String> settings) {
    synchronized (SOURCES) {
      SharedSource shared = SOURCES.get(settings);
      if (shared != null) {
        shared._users++;
        return shared;
      }
    }
    String name = sourceName(settings);
    CachingTokenSource created =
        new CachingTokenSource(name, newTokenSource(settings), Clock.systemUTC(), INITIAL_BACKOFF_MS,
            OAuthAuthProvider::scheduleRefresh);
    SharedSource shared;
    boolean added;
    synchronized (SOURCES) {
      shared = SOURCES.get(settings);
      added = shared == null;
      if (added) {
        shared = new SharedSource(settings, created, name);
        SOURCES.put(settings, shared);
      }
      shared._users++;
    }
    if (added) {
      created.start();
    } else {
      created.close();
    }
    return shared;
  }

  /// A provider of this source was garbage collected: when it was the last one, close the source after the release
  /// delay unless a provider with the same settings is created meanwhile.
  private static void release(SharedSource shared) {
    synchronized (SOURCES) {
      if (--shared._users > 0 || SOURCES.get(shared._settings) != shared) {
        return;
      }
    }
    scheduleRefresh(() -> closeIfUnused(shared), _releaseDelayMs);
  }

  private static void closeIfUnused(SharedSource shared) {
    synchronized (SOURCES) {
      if (shared._users > 0 || !SOURCES.remove(shared._settings, shared)) {
        return;
      }
    }
    LOGGER.info("Token source {}: no longer used by any provider, stopping its refresh", shared._name);
    shared._cache.close();
  }

  private static String sourceName(Map<String, String> settings) {
    PinotConfiguration config = new PinotConfiguration(new HashMap<>(settings));
    return config.getProperty("name", config.getProperty("source", ClientCredentialsTokenSource.TYPE).trim());
  }

  /// A new, initialized token source for these settings (those of a namespace, without its prefix), not shared and
  /// not cached: the caller fetches from it and closes it, which also closes the class loader of a `java` source.
  /// Also used by [ServiceTokens].
  static OAuthTokenSource newTokenSource(Map<String, String> settings) {
    PinotConfiguration config = new PinotConfiguration(new HashMap<>(settings));
    String type = config.getProperty("source", ClientCredentialsTokenSource.TYPE).trim();
    String name = config.getProperty("name", type);
    OAuthTokenSource source;
    ClassLoader classLoader = OAuthAuthProvider.class.getClassLoader();
    HandlerClassLoader isolated = null;
    switch (type) {
      case ClientCredentialsTokenSource.TYPE:
        source = new ClientCredentialsTokenSource();
        break;
      case GoogleServiceAccountTokenSource.TYPE:
        source = new GoogleServiceAccountTokenSource();
        break;
      case HttpTokenSource.TYPE:
        source = new HttpTokenSource();
        break;
      case OAuth2Authenticator.TYPE_JAVA: {
        String className = config.getProperty("class");
        if (className == null || className.trim().isEmpty()) {
          throw new IllegalArgumentException("Token source " + name + ": source java needs class");
        }
        File jarDir = new File(config.getProperty("jar.dir",
            new File(OAuth2Authenticator.defaultHandlersDir(), name).getPath()));
        isolated = HandlerClassLoader.forDirectory(jarDir, classLoader);
        classLoader = isolated;
        try {
          Object instance = Class.forName(className.trim(), true, classLoader).getDeclaredConstructor().newInstance();
          if (!(instance instanceof OAuthTokenSource)) {
            throw new IllegalStateException("Token source " + name + ": '" + className + "' does not implement "
                + OAuthTokenSource.class.getName());
          }
          source = (OAuthTokenSource) instance;
        } catch (ReflectiveOperationException | LinkageError e) {
          closeQuietly(isolated, name);
          throw new IllegalStateException("Token source " + name + ": cannot create '" + className + "'", e);
        } catch (RuntimeException e) {
          closeQuietly(isolated, name);
          throw e;
        }
        break;
      }
      default:
        throw new IllegalArgumentException("Token source " + name + ": unsupported source '" + type + "'");
    }
    SecretResolver secrets = alias -> {
      String value = config.getProperty(alias);
      if (value == null || value.isEmpty()) {
        throw new IllegalArgumentException("Token source " + name + ": no secret under '" + alias + "'");
      }
      return value.toCharArray();
    };
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    thread.setContextClassLoader(classLoader);
    boolean initialized = false;
    try {
      source.init(new HandlerContext() {
        @Override
        public String getName() {
          return name;
        }

        @Override
        public PinotConfiguration getConfig() {
          return config;
        }

        @Override
        public SecretResolver getSecretResolver() {
          return secrets;
        }

        @Override
        public Clock getClock() {
          return Clock.systemUTC();
        }
      });
      initialized = true;
    } finally {
      thread.setContextClassLoader(previous);
      if (!initialized && isolated != null) {
        closeQuietly(isolated, name);
      }
    }
    return isolated == null ? source : new IsolatedTokenSource(source, isolated, name);
  }

  private static void closeQuietly(HandlerClassLoader classLoader, String name) {
    try {
      classLoader.close();
    } catch (IOException e) {
      LOGGER.warn("Token source {}: failed to close its class loader", name, e);
    }
  }

  /// A `java` token source with the class loader of its jars, closed with it so that its jar files are released.
  static final class IsolatedTokenSource implements OAuthTokenSource {
    private final OAuthTokenSource _source;
    private final HandlerClassLoader _classLoader;
    private final String _name;

    IsolatedTokenSource(OAuthTokenSource source, HandlerClassLoader classLoader, String name) {
      _source = source;
      _classLoader = classLoader;
      _name = name;
    }

    /// Initialized by [#newTokenSource] with its class loader as the context class loader.
    @Override
    public void init(HandlerContext context) {
      throw new IllegalStateException("Token source " + _name + " is already initialized");
    }

    @Override
    public AccessToken fetch() {
      return _source.fetch();
    }

    @Override
    public void close() {
      try {
        _source.close();
      } finally {
        closeQuietly(_classLoader, _name);
      }
    }

    /// For tests.
    HandlerClassLoader getClassLoader() {
      return _classLoader;
    }
  }

  /// One daemon thread refreshes the tokens of all sources of the process ahead of expiry.
  private static synchronized Future<?> scheduleRefresh(Runnable task, long delayMs) {
    if (_refresher == null) {
      ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1, runnable -> {
        Thread thread = new Thread(runnable, "pinot-oauth2-token-refresh");
        thread.setDaemon(true);
        return thread;
      });
      executor.setRemoveOnCancelPolicy(true);
      _refresher = executor;
    }
    return _refresher.schedule(task, delayMs, TimeUnit.MILLISECONDS);
  }

  /// For tests: whether a shared source exists for these settings (without the provider class).
  static boolean hasSharedSource(Map<String, String> settings) {
    synchronized (SOURCES) {
      return SOURCES.containsKey(new TreeMap<>(settings));
    }
  }

  /// For tests: forget shared sources and stop their background refreshes.
  static void clearSharedSources() {
    List<SharedSource> sources;
    synchronized (SOURCES) {
      sources = new ArrayList<>(SOURCES.values());
      SOURCES.clear();
    }
    sources.forEach(shared -> shared._cache.close());
  }
}
