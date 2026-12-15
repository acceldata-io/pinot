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

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;
import javax.annotation.Nullable;
import javax.net.ssl.SSLContext;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// HTTP calls from token handlers to an identity provider: connect and request timeouts, no redirects (a redirect is
/// never followed with a token or a client secret), and a response size cap. Thread-safe; one per handler.
///
/// Identity provider URLs must use https (see [#requireHttps]): tokens, client secrets and signing keys travel over
/// them. `allow.insecure=true` in a handler's or token source's settings also allows plain http, for test providers
/// only.
final class ProviderHttp {
  private static final Logger LOGGER = LoggerFactory.getLogger(ProviderHttp.class);
  static final int DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024;
  /// Setting of a handler or token source that also allows plain http provider URLs (default false).
  static final String ALLOW_INSECURE = "allow.insecure";

  private final HttpClient _client;
  private final Duration _timeout;
  private final int _maxResponseBytes;

  ProviderHttp(long timeoutMs, int maxResponseBytes) {
    this(timeoutMs, maxResponseBytes, null);
  }

  /// @param sslContext TLS context for the provider (own key for mutual TLS, own trust store), or `null` for the JVM's
  ProviderHttp(long timeoutMs, int maxResponseBytes, @Nullable SSLContext sslContext) {
    _timeout = Duration.ofMillis(timeoutMs);
    _maxResponseBytes = maxResponseBytes;
    HttpClient.Builder builder =
        HttpClient.newBuilder().connectTimeout(_timeout).followRedirects(HttpClient.Redirect.NEVER);
    if (sslContext != null) {
      builder.sslContext(sslContext);
    }
    _client = builder.build();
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
    HttpResponse<byte[]> response;
    try {
      response = _client.send(request, HttpResponse.BodyHandlers.ofByteArray());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IOException("Interrupted calling " + request.uri().getHost(), e);
    }
    byte[] body = response.body() == null ? new byte[0] : response.body();
    if (body.length > _maxResponseBytes) {
      throw new IOException("Answer from " + request.uri().getHost() + " exceeds " + _maxResponseBytes + " bytes");
    }
    return new Answer(response.statusCode(), new String(body, StandardCharsets.UTF_8));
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
