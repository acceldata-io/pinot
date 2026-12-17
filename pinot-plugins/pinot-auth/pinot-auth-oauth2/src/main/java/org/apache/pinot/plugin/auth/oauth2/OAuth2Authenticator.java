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

import com.nimbusds.jwt.JWTParser;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import javax.annotation.Nullable;
import org.apache.pinot.plugin.auth.spi.AuthCredential;
import org.apache.pinot.plugin.auth.spi.AuthMethod;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.OAuthTokenHandler;
import org.apache.pinot.plugin.auth.spi.PinotAuthenticator;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.plugin.auth.spi.TokenIdentity;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.plugin.PluginManager;


/// The `oauth2` authentication method: routes each bearer token to one of the configured token handlers and turns the
/// result into a [PinotPrincipal]. Several identity providers are several handlers under this one method, built-in
/// (`jwt`, `google`, `introspection`, `http`) or custom (`java`, loaded from their own jar). Thread-safe after [#init].
///
/// Routing:
/// - tokens larger than `max.token.bytes` (default 16384) are rejected;
/// - a JWT goes only to the handler whose `issuer` equals its (not yet verified) `iss`, whatever the handler type; an
///   issuer no handler claims is rejected;
/// - any other token (opaque, or a JWT without `iss`) goes to the handlers that claim no issuer (or take opaque
///   tokens): those whose `token.pattern` (regex) matches it, or all of them, in configured order. The first handler
///   that accepts the token decides; a handler that does not know the token (returns nothing) or rejects it (e.g. its
///   provider answers "not active") passes it to the next one, and a token every handler rejects is refused with the
///   first rejection. A failure to check the token (provider unavailable or timing out, handler error) refuses it at
///   once without trying later handlers, so that the outcome never depends on which provider is down; give each
///   handler a `token.pattern` to keep one provider's outage from refusing another provider's tokens. Rejections are
///   cached by each handler for itself only (`negative.cache.seconds`), so one handler's rejection never refuses a
///   token another handler accepts.
///
/// Every handler runs guarded (see [GuardedHandler]): a failure or a timeout (`timeout.ms`, default 5000) rejects the
/// token, it never lets it through; accepted results are cached for `cache.ttl.seconds` (default 60 for `jwt`,
/// `google` and `java`; never beyond the token's expiry; `introspection` and `http` handlers cache themselves).
/// Handlers that do not run inline share a bounded pool of `handler.threads.max` threads (default the larger of 16 and
/// 4 per processor): when every thread is busy (e.g. a provider that stops answering), further calls are refused at
/// once as "Identity provider unavailable" (401, counted as `unavailable`) instead of starting more threads. A JWT
/// cannot be revoked before it expires, so caching its accepted signature check changes nothing but the cost; the
/// only difference is that a signing key removed from the provider's key set is still honoured for up to the cache
/// time, on top of the handler's key set cache (`jwks.cache.ttl.seconds`, default 900 s, see [JwtTokenHandler]).
/// `jwt` and `google` handlers run on the caller's thread (local checks).
///
/// Settings (`pinot.auth.oauth2.*`):
/// - `token.schemes`: comma-separated `Authorization` schemes accepted in addition to `Bearer`, for clients of an
///   in-house identity provider that send its own scheme (e.g. `O-Bearer <token>`); the token after any accepted
///   scheme is routed like a bearer token. `Bearer` is always accepted: Pinot's own calls between its roles use it
/// - `handler.threads.max`: maximum threads running handler calls that do not run inline, for all handlers together
///   (default max(16, 4 x processors)); calls beyond it are refused, not queued
/// - `handlers`: comma-separated handler names, in order; `max.token.bytes`; `handlers.dir`: directory of custom
///   handler jars (default `auth-handlers` next to the first plugins directory, e.g. `<Pinot home>/auth-handlers`;
///   never inside a plugins directory, whose jars Pinot puts on its own classpath)
/// - `handler.<name>.type`: `jwt` (default, see [JwtTokenHandler]), `google` (see [GoogleHandlerPreset]),
///   `introspection` (see [IntrospectionTokenHandler]), `http` (see [HttpTokenHandler]) or `java`
/// - `handler.<name>.allow.insecure` (default false): identity provider URLs of built-in handlers (key sets, discovery,
///   introspection, http calls) must be https; `true` also allows plain http, logged as a warning at start, for a test
///   identity provider only
/// - for `java`: `handler.<name>.class` (required), `handler.<name>.jar.dir` (default `<handlers.dir>/<name>`),
///   `handler.<name>.issuer` and / or `handler.<name>.token.pattern`; every other `handler.<name>.*` setting is passed
///   to the handler. `handler.<name>.allow.classpath=true` loads the class from Pinot's own classpath instead (only for
///   handlers shipped with Pinot)
///
/// Each handler's result is mapped to the Pinot principal by its [IdentityMapper] (`handler.<name>.user.rules`,
/// `groups.*`, `required.scopes`, `scopes.as.groups`, `service.*`), so user and group names match the authorization
/// rules.
public class OAuth2Authenticator implements PinotAuthenticator {
  public static final int DEFAULT_MAX_TOKEN_BYTES = 16 * 1024;
  public static final String HANDLERS_DIR_NAME = "auth-handlers";
  static final String HANDLER_THREADS_MAX = "handler.threads.max";
  static final String TYPE_JAVA = "java";

  private final Map<String, GuardedHandler> _handlersByIssuer = new LinkedHashMap<>();
  private final List<RoutedHandler> _issuerlessHandlers = new ArrayList<>();
  private final List<GuardedHandler> _allHandlers = new ArrayList<>();
  private final List<HandlerClassLoader> _classLoaders = new ArrayList<>();
  /// Identity mapping of each handler.
  private final Map<GuardedHandler, IdentityMapper> _mappers = new IdentityHashMap<>();
  private ExecutorService _executor;
  private int _maxTokenBytes;
  /// Accepted `Authorization` schemes, lower-cased: `bearer` plus `token.schemes`.
  private Set<String> _schemes = Set.of(AuthMethod.OAUTH2.getScheme().toLowerCase(Locale.ROOT));
  /// An HTTP authentication scheme is an RFC 9110 token.
  private static final Pattern SCHEME = Pattern.compile("[A-Za-z0-9!#$%&'*+.^_`|~-]+");
  private String _challenge;

  private static final class RoutedHandler {
    final GuardedHandler _handler;
    @Nullable
    final Pattern _pattern;

    RoutedHandler(GuardedHandler handler, @Nullable Pattern pattern) {
      _handler = handler;
      _pattern = pattern;
    }
  }

  @Override
  public AuthMethod getMethod() {
    return AuthMethod.OAUTH2;
  }

  @Override
  public boolean acceptsScheme(String scheme) {
    return scheme != null && _schemes.contains(scheme.toLowerCase(Locale.ROOT));
  }

  @Override
  public void init(PinotConfiguration config, SecretResolver secretResolver) {
    _maxTokenBytes = config.getProperty("max.token.bytes", DEFAULT_MAX_TOKEN_BYTES);
    Set<String> schemes = new LinkedHashSet<>(_schemes);
    for (String scheme : JwtTokenHandler.csv(config.getProperty("token.schemes", ""))) {
      if (!SCHEME.matcher(scheme).matches()) {
        throw new IllegalArgumentException("pinot.auth.oauth2.token.schemes: '" + scheme + "' is not an HTTP "
            + "authentication scheme (letters, digits and !#$%&'*+.^_`|~- only)");
      }
      if (scheme.equalsIgnoreCase(AuthMethod.BASIC.getScheme())) {
        throw new IllegalArgumentException("pinot.auth.oauth2.token.schemes: '" + scheme + "' is the Basic method's "
            + "scheme, not a token scheme");
      }
      schemes.add(scheme.toLowerCase(Locale.ROOT));
    }
    _schemes = Collections.unmodifiableSet(schemes);
    _challenge = AuthenticationException.challengeFor(AuthMethod.OAUTH2) + ", error=\"invalid_token\"";
    int maxThreads = config.getProperty(HANDLER_THREADS_MAX, defaultMaxHandlerThreads());
    if (maxThreads < 1) {
      throw new IllegalArgumentException("pinot.auth.oauth2." + HANDLER_THREADS_MAX + " must be at least 1");
    }
    AtomicInteger threadIds = new AtomicInteger();
    // No queue: a call either gets a thread now or is refused, so a provider that stops answering cannot make the
    // process start a thread per request
    _executor = new ThreadPoolExecutor(0, maxThreads, 60L, TimeUnit.SECONDS, new SynchronousQueue<>(), runnable -> {
      Thread thread = new Thread(runnable, "oauth2-token-handler-" + threadIds.incrementAndGet());
      thread.setDaemon(true);
      return thread;
    }, new ThreadPoolExecutor.AbortPolicy());
    String names = config.getProperty("handlers");
    if (names == null || JwtTokenHandler.csv(names).isEmpty()) {
      throw new IllegalArgumentException("pinot.auth.oauth2.handlers must name at least one token handler");
    }
    String handlersDirSetting = config.getProperty("handlers.dir");
    File handlersDir = handlersDirSetting != null && !handlersDirSetting.trim().isEmpty()
        ? new File(handlersDirSetting.trim()) : defaultHandlersDir();
    for (String name : JwtTokenHandler.csv(names)) {
      addHandler(name, config.subset("handler." + name), secretResolver, handlersDir);
    }
  }

  private void addHandler(String name, PinotConfiguration handlerConfig, SecretResolver secretResolver,
      File handlersDir) {
    String type = handlerConfig.getProperty("type", JwtTokenHandler.TYPE);
    OAuthTokenHandler handler;
    ClassLoader classLoader = getClass().getClassLoader();
    String issuer;
    Set<String> issuerAliases = Collections.emptySet();
    long defaultCacheSeconds = 0;
    boolean cacheDisabled = false;
    boolean inline = false;
    switch (type) {
      case JwtTokenHandler.TYPE:
      case GoogleHandlerPreset.TYPE: {
        PinotConfiguration jwtConfig =
            GoogleHandlerPreset.TYPE.equals(type) ? GoogleHandlerPreset.toJwtConfig(handlerConfig) : handlerConfig;
        JwtTokenHandler jwt = new JwtTokenHandler();
        jwt.init(new SimpleHandlerContext(name, jwtConfig, secretResolver),
            GoogleHandlerPreset.TYPE.equals(type) ? GoogleHandlerPreset.ISSUER_ALIASES : Collections.emptySet());
        handler = jwt;
        issuer = jwt.getIssuer();
        issuerAliases = jwt.getIssuers();
        // Local signature check: cache accepted tokens (until min(ttl, exp)) and run it on the caller's thread
        defaultCacheSeconds = 60;
        inline = true;
        break;
      }
      case IntrospectionTokenHandler.TYPE: {
        IntrospectionTokenHandler introspection = new IntrospectionTokenHandler();
        introspection.init(new SimpleHandlerContext(name, handlerConfig, secretResolver));
        handler = introspection;
        issuer = introspection.getIssuer();
        // The handler caches itself (positive and negative answers); a second cache here would only hide its counters
        cacheDisabled = true;
        break;
      }
      case HttpTokenHandler.TYPE: {
        HttpTokenHandler http = new HttpTokenHandler();
        http.init(new SimpleHandlerContext(name, handlerConfig, secretResolver));
        handler = http;
        issuer = http.getIssuer();
        cacheDisabled = true;
        break;
      }
      case TYPE_JAVA: {
        String className = handlerConfig.getProperty("class");
        if (className == null || className.trim().isEmpty()) {
          throw new IllegalArgumentException("Handler " + name + ": type java needs class");
        }
        if (!handlerConfig.getProperty("allow.classpath", false)) {
          File jarDir = new File(handlerConfig.getProperty("jar.dir", new File(handlersDir, name).getPath()));
          HandlerClassLoader loader = HandlerClassLoader.forDirectory(jarDir, classLoader);
          _classLoaders.add(loader);
          classLoader = loader;
        }
        handler = instantiate(name, className.trim(), classLoader);
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        thread.setContextClassLoader(classLoader);
        try {
          handler.init(new SimpleHandlerContext(name, handlerConfig, secretResolver));
        } finally {
          thread.setContextClassLoader(previous);
        }
        issuer = handlerConfig.getProperty("issuer");
        defaultCacheSeconds = 60;
        break;
      }
      default:
        throw new IllegalArgumentException("Handler " + name + ": unsupported type '" + type + "'");
    }
    GuardedHandler guarded = new GuardedHandler(name, handler, classLoader, _executor,
        handlerConfig.getProperty("timeout.ms", 5000L),
        cacheDisabled ? 0 : handlerConfig.getProperty("cache.ttl.seconds", defaultCacheSeconds) * 1000, inline);
    _allHandlers.add(guarded);
    _mappers.put(guarded, new IdentityMapper(name, handlerConfig));
    boolean hasIssuer = issuer != null && !issuer.trim().isEmpty();
    if (hasIssuer) {
      Set<String> issuers = new LinkedHashSet<>();
      issuers.add(issuer.trim());
      issuers.addAll(issuerAliases);
      for (String accepted : issuers) {
        if (_handlersByIssuer.putIfAbsent(accepted, guarded) != null) {
          throw new IllegalArgumentException("Two handlers claim issuer '" + accepted + "'");
        }
      }
    }
    // Opaque tokens carry no issuer, so a handler that checks them with the provider (introspection, http) also takes
    // the tokens no issuer routes, unless opaque.tokens=false
    boolean checksWithProvider = IntrospectionTokenHandler.TYPE.equals(type) || HttpTokenHandler.TYPE.equals(type);
    if (!hasIssuer || handlerConfig.getProperty("opaque.tokens", checksWithProvider)) {
      String pattern = handlerConfig.getProperty("token.pattern");
      _issuerlessHandlers.add(new RoutedHandler(guarded,
          pattern == null || pattern.trim().isEmpty() ? null : Pattern.compile(pattern.trim())));
    }
  }

  static int defaultMaxHandlerThreads() {
    return Math.max(16, 4 * Runtime.getRuntime().availableProcessors());
  }

  /// The default directory of custom handler jars: `auth-handlers` next to the first plugins directory
  /// (`plugins.dir`), e.g. `<Pinot home>/auth-handlers`. Handler jars must not live inside a plugins directory: Pinot's
  /// launcher puts every jar found there on Pinot's own classpath and the plugin manager registers each such
  /// directory as a plugin, which would undo the isolation of handlers from Pinot's dependencies.
  static File defaultHandlersDir() {
    String pluginsDirs = System.getProperty(PluginManager.PLUGINS_DIR_PROPERTY_NAME);
    if (pluginsDirs != null && !pluginsDirs.trim().isEmpty()) {
      File parent = new File(pluginsDirs.split(";")[0].trim()).getAbsoluteFile().getParentFile();
      if (parent != null) {
        return new File(parent, HANDLERS_DIR_NAME);
      }
    }
    return new File(HANDLERS_DIR_NAME).getAbsoluteFile();
  }

  private static OAuthTokenHandler instantiate(String name, String className, ClassLoader classLoader) {
    Object instance;
    try {
      instance = Class.forName(className, true, classLoader).getDeclaredConstructor().newInstance();
    } catch (ReflectiveOperationException | LinkageError e) {
      throw new IllegalStateException("Handler " + name + ": cannot create '" + className + "'", e);
    }
    if (!(instance instanceof OAuthTokenHandler)) {
      throw new IllegalStateException("Handler " + name + ": '" + className + "' does not implement "
          + OAuthTokenHandler.class.getName());
    }
    return (OAuthTokenHandler) instance;
  }

  @Override
  public PinotPrincipal authenticate(AuthCredential credential) {
    String token = credential.getValue();
    if (token.getBytes(StandardCharsets.UTF_8).length > _maxTokenBytes) {
      throw new AuthenticationException("Token larger than " + _maxTokenBytes + " bytes", _challenge);
    }
    return route(token);
  }

  private PinotPrincipal route(String token) {
    String issuer = unverifiedIssuer(token);
    if (issuer != null) {
      GuardedHandler handler = _handlersByIssuer.get(issuer);
      if (handler == null) {
        throw new AuthenticationException("Token issuer is not configured", _challenge);
      }
      TokenIdentity identity = handler.validate(token);
      if (identity == null) {
        throw new AuthenticationException("Token not accepted", _challenge);
      }
      return _mappers.get(handler).map(identity);
    }
    AuthenticationException firstRejection = null;
    for (RoutedHandler routed : _issuerlessHandlers) {
      if (routed._pattern != null && !routed._pattern.matcher(token).matches()) {
        continue;
      }
      TokenIdentity identity;
      try {
        identity = routed._handler.validate(token);
      } catch (AuthenticationException e) {
        if (GuardedHandler.isFailure(e)) {
          // The token could not be checked: refuse it now rather than let the outcome depend on which provider is up
          throw e;
        }
        // Rejected by this handler's provider: the token may belong to another handler's provider
        if (firstRejection == null) {
          firstRejection = e;
        }
        continue;
      }
      if (identity != null) {
        // Accepted: this handler's mapping (required scopes, user rules) decides, a refusal there is final
        return _mappers.get(routed._handler).map(identity);
      }
    }
    if (firstRejection != null) {
      throw firstRejection;
    }
    throw new AuthenticationException("Token not recognised by any configured identity provider", _challenge);
  }

  /// The `iss` of a JWT before verification, used only to pick the handler; `null` for a token that is not a JWT.
  @Nullable
  static String unverifiedIssuer(String token) {
    if (token.chars().filter(c -> c == '.').count() != 2) {
      return null;
    }
    try {
      return JWTParser.parse(token).getJWTClaimsSet().getIssuer();
    } catch (ParseException e) {
      return null;
    }
  }

  @Override
  public void close() {
    for (GuardedHandler handler : _allHandlers) {
      handler.close();
    }
    for (HandlerClassLoader loader : _classLoaders) {
      try {
        loader.close();
      } catch (Exception e) {
        // best effort
      }
    }
    if (_executor != null) {
      _executor.shutdownNow();
    }
  }
}
