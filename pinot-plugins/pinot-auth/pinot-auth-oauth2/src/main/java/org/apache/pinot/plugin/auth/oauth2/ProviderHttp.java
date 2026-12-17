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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Flow;
import javax.annotation.Nullable;
import javax.net.ssl.SSLContext;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// HTTP calls from token handlers to an identity provider: connect and request timeouts, no redirects (a redirect is
/// never followed with a token or a client secret), and a response size cap enforced while the answer is read, so an
/// oversized answer is dropped once it passes the cap instead of being read into memory first. Thread-safe; one per
/// handler.
///
/// Instances without their own TLS context share one JDK HTTP client per connect timeout: a client keeps a selector
/// thread and its connections until it is garbage collected, so token sources created per call (e.g. by
/// [ServiceTokens]) would otherwise leave one behind per call. An instance with its own TLS context (mutual TLS) has
/// its own client, released by [#close()].
///
/// Identity provider URLs must use https (see [#requireHttps]): tokens, client secrets and signing keys travel over
/// them. `allow.insecure=true` in a handler's or token source's settings also allows plain http, for test providers
/// only.
final class ProviderHttp {
  private static final Logger LOGGER = LoggerFactory.getLogger(ProviderHttp.class);
  static final int DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024;
  /// Setting of a handler or token source that also allows plain http provider URLs (default false).
  static final String ALLOW_INSECURE = "allow.insecure";
  private static final Map<Duration, HttpClient> SHARED_CLIENTS = new ConcurrentHashMap<>();

  private final HttpClient _client;
  private final boolean _ownClient;
  private final Duration _timeout;
  private final int _maxResponseBytes;

  ProviderHttp(long timeoutMs, int maxResponseBytes) {
    this(timeoutMs, maxResponseBytes, null);
  }

  /// @param sslContext TLS context for the provider (own key for mutual TLS, own trust store), or `null` for the JVM's
  ProviderHttp(long timeoutMs, int maxResponseBytes, @Nullable SSLContext sslContext) {
    _timeout = Duration.ofMillis(timeoutMs);
    _maxResponseBytes = maxResponseBytes;
    _ownClient = sslContext != null;
    _client = _ownClient ? newClient(_timeout).sslContext(sslContext).build()
        : SHARED_CLIENTS.computeIfAbsent(_timeout, timeout -> newClient(timeout).build());
  }

  private static HttpClient.Builder newClient(Duration connectTimeout) {
    return HttpClient.newBuilder().connectTimeout(connectTimeout).followRedirects(HttpClient.Redirect.NEVER);
  }

  /// Releases this instance's own HTTP client (one with its own TLS context) where the Java runtime can close one
  /// (Java 21 and later; before that it is released when garbage collected). A shared client stays open for the
  /// other instances.
  void close() {
    if (_ownClient && _client instanceof AutoCloseable) {
      try {
        ((AutoCloseable) _client).close();
      } catch (Exception e) {
        LOGGER.debug("Failed to close an identity provider HTTP client", e);
      }
    }
  }

  /// For tests: the HTTP client of this instance.
  HttpClient getClient() {
    return _client;
  }

  /// Status and body of a provider answer.
  static final class Answer {
    final int _status;
    final String _body;

    Answer(int status, String body) {
      _status = status;
      _body = body;
    }

    boolean isOk() {
      return _status >= 200 && _status < 300;
    }
  }

  long getTimeoutMs() {
    return _timeout.toMillis();
  }

  Answer get(String url, Map<String, String> headers)
      throws IOException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(_timeout).GET();
    headers.forEach(builder::header);
    return send(builder.build());
  }

  Answer postForm(String url, Map<String, String> form, Map<String, String> headers)
      throws IOException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).timeout(_timeout)
        .header("Content-Type", "application/x-www-form-urlencoded").header("Accept", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(form(form)));
    headers.forEach(builder::header);
    return send(builder.build());
  }

  Answer send(HttpRequest request)
      throws IOException {
    String host = request.uri().getHost();
    HttpResponse<byte[]> response;
    try {
      response = _client.send(request, info -> new LimitedBody(host, _maxResponseBytes));
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IOException("Interrupted calling " + host, e);
    }
    byte[] body = response.body() == null ? new byte[0] : response.body();
    return new Answer(response.statusCode(), new String(body, StandardCharsets.UTF_8));
  }

  /// Collects an answer body up to a size cap: past the cap the transfer is cancelled (the connection is dropped) and
  /// the body fails, without reading or keeping the rest.
  static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
    private final String _host;
    private final int _maxBytes;
    private final ByteArrayOutputStream _body = new ByteArrayOutputStream();
    private final CompletableFuture<byte[]> _result = new CompletableFuture<>();
    private Flow.Subscription _subscription;

    LimitedBody(String host, int maxBytes) {
      _host = host;
      _maxBytes = maxBytes;
    }

    @Override
    public CompletionStage<byte[]> getBody() {
      return _result;
    }

    @Override
    public void onSubscribe(Flow.Subscription subscription) {
      _subscription = subscription;
      subscription.request(Long.MAX_VALUE);
    }

    @Override
    public void onNext(List<ByteBuffer> buffers) {
      if (_result.isDone()) {
        return;
      }
      for (ByteBuffer buffer : buffers) {
        int length = buffer.remaining();
        if (length > _maxBytes - _body.size()) {
          _subscription.cancel();
          _result.completeExceptionally(new IOException("Answer from " + _host + " exceeds " + _maxBytes + " bytes"));
          return;
        }
        byte[] chunk = new byte[length];
        buffer.get(chunk);
        _body.write(chunk, 0, length);
      }
    }

    @Override
    public void onError(Throwable throwable) {
      _result.completeExceptionally(throwable);
    }

    @Override
    public void onComplete() {
      _result.complete(_body.toByteArray());
    }
  }

  /// Whether these handler or token source settings allow plain http provider URLs (`allow.insecure`).
  static boolean allowInsecure(PinotConfiguration config) {
    return config.getProperty(ALLOW_INSECURE, false);
  }

  /// Refuses a provider URL that does not use https. With `allowInsecure`, a plain http URL is accepted and logged as
  /// a warning; any other scheme is always refused. Host names get no exception (`localhost` included): the setting
  /// is the one way to use plain http.
  ///
  /// @param owner the handler or token source, e.g. `Handler corp`, for the message
  /// @param setting where the URL comes from, e.g. `jwks.url`, for the message
  /// @throws IllegalArgumentException when the URL is not allowed
  static void requireHttps(String owner, String setting, String url, boolean allowInsecure) {
    String scheme = scheme(url);
    if (scheme.equals("https")) {
      return;
    }
    if (scheme.equals("http") && allowInsecure) {
      LOGGER.warn("{}: {} {} uses plain http, allowed by {}=true. Tokens and secrets sent to it are not protected; "
          + "use https outside tests", owner, setting, display(url), ALLOW_INSECURE);
      return;
    }
    throw new IllegalArgumentException(owner + ": " + setting + " must be an https URL, got '" + display(url) + "'"
        + (scheme.equals("http") ? " (" + ALLOW_INSECURE + "=true allows plain http, for a test identity provider "
        + "only)" : ""));
  }

  private static String scheme(String url) {
    int end = url.indexOf("://");
    return end <= 0 ? "" : url.substring(0, end).trim().toLowerCase(Locale.ROOT);
  }

  /// The URL for messages: without user info, query or fragment, which may carry credentials.
  static String display(String url) {
    String shown = url.trim();
    int cut = shown.length();
    for (char c : new char[]{'?', '#'}) {
      int at = shown.indexOf(c);
      if (at >= 0 && at < cut) {
        cut = at;
      }
    }
    shown = shown.substring(0, cut);
    int authority = shown.indexOf("://");
    int start = authority < 0 ? 0 : authority + 3;
    int pathStart = shown.indexOf('/', start);
    int at = shown.lastIndexOf('@', pathStart < 0 ? shown.length() - 1 : pathStart);
    if (at >= start) {
      shown = shown.substring(0, start) + shown.substring(at + 1);
    }
    return shown;
  }

  static String form(Map<String, String> form) {
    StringJoiner joiner = new StringJoiner("&");
    form.forEach((key, value) -> joiner.add(
        URLEncoder.encode(key, StandardCharsets.UTF_8) + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8)));
    return joiner.toString();
  }

  /// HTTP Basic client authentication as in RFC 6749 section 2.3.1: id and secret form-encoded, then Base64.
  static String basic(String clientId, char[] secret) {
    String pair = URLEncoder.encode(clientId, StandardCharsets.UTF_8) + ":"
        + URLEncoder.encode(new String(secret), StandardCharsets.UTF_8);
    return "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8));
  }
}
