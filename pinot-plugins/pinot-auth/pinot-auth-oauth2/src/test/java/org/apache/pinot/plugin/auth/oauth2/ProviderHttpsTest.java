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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// Identity provider URLs must use https: every built-in handler and token source refuses a plain http URL at start
/// unless its settings say `allow.insecure=true`; other schemes are refused even then. Host names get no exception.
public class ProviderHttpsTest {
  private static final SecretResolver SECRETS = alias -> "s3cret".toCharArray();

  private HttpServer _server;
  private String _base;

  @BeforeClass
  public void start()
      throws IOException {
    _server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    _server.setExecutor(Executors.newCachedThreadPool());
    _base = "http://127.0.0.1:" + _server.getAddress().getPort();
    // A discovery document whose endpoints use a scheme that is never allowed
    _server.createContext("/idp/.well-known/openid-configuration", exchange -> reply(exchange,
        "{\"issuer\":\"" + _base + "/idp\",\"jwks_uri\":\"ftp://idp.example.com/keys\","
            + "\"introspection_endpoint\":\"ftp://idp.example.com/introspect\","
            + "\"token_endpoint\":\"ftp://idp.example.com/token\"}"));
    _server.start();
  }

  @AfterClass
  public void stop() {
    _server.stop(0);
  }

  private static void reply(HttpExchange exchange, String body)
      throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(200, bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }

  private static void assertRefused(Runnable init, String settingPart) {
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, init::run);
    assertTrue(e.getMessage().contains("must be an https URL"), e.getMessage());
    assertTrue(e.getMessage().contains(settingPart), e.getMessage());
  }

  /// Runs `init` with `url` as plain http (refused), plain http with allow.insecure=true (allowed) and https (allowed).
  private static void checkUrlSetting(Map<String, Object> base, String key, String path,
      Consumer<Map<String, Object>> init) {
    Map<String, Object> plain = new HashMap<>(base);
    plain.put(key, "http://idp.example.com" + path);
    assertRefused(() -> init.accept(plain), key);
    Map<String, Object> loopback = new HashMap<>(base);
    loopback.put(key, "http://localhost:8080" + path);
    assertRefused(() -> init.accept(loopback), key);
    Map<String, Object> allowed = new HashMap<>(plain);
    allowed.put("allow.insecure", "true");
    init.accept(allowed);
    Map<String, Object> secure = new HashMap<>(base);
    secure.put(key, "https://idp.example.com" + path);
    init.accept(secure);
  }

  @Test
  public void testRequireHttps() {
    ProviderHttp.requireHttps("Handler a", "jwks.url", "https://idp.example.com/keys", false);
    ProviderHttp.requireHttps("Handler a", "jwks.url", "HTTPS://idp.example.com/keys", false);
    ProviderHttp.requireHttps("Handler a", "jwks.url", "http://idp.example.com/keys", true);
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> ProviderHttp.requireHttps(
        "Handler a", "request.url", "http://user:pw@idp.example.com/check?key=k3y#x", false));
    assertTrue(e.getMessage().contains("Handler a: request.url must be an https URL, got "
        + "'http://idp.example.com/check'"), e.getMessage());
    assertTrue(e.getMessage().contains("allow.insecure=true"), e.getMessage());
    assertFalse(e.getMessage().contains("k3y") || e.getMessage().contains("pw"), e.getMessage());
    // Other schemes, and URLs without a scheme, are refused even with allow.insecure
    for (String url : new String[]{"ftp://idp.example.com/keys", "file:///etc/keys.json", "idp.example.com/keys",
        "${token}"}) {
      expectThrows(IllegalArgumentException.class, () -> ProviderHttp.requireHttps("Handler a", "jwks.url", url, true));
    }
  }

  @Test
  public void testJwtHandler() {
    Map<String, Object> base = new HashMap<>();
    base.put("issuer", "https://idp.example.com");
    base.put("audiences", "pinot");
    checkUrlSetting(base, "jwks.url", "/keys", config -> new JwtTokenHandler().init(
        new SimpleHandlerContext("corp", new PinotConfiguration(config), SECRETS)));

    // Discovery from a plain http issuer is refused before anything is fetched
    Map<String, Object> discovery = new HashMap<>(base);
    discovery.put("issuer", "http://idp.example.com");
    assertRefused(() -> new JwtTokenHandler().init(
        new SimpleHandlerContext("corp", new PinotConfiguration(discovery), SECRETS)), "discovery");
    // The discovered jwks_uri is checked too
    Map<String, Object> discovered = new HashMap<>(base);
    discovered.put("issuer", _base + "/idp");
    discovered.put("allow.insecure", "true");
    assertRefused(() -> new JwtTokenHandler().init(
        new SimpleHandlerContext("corp", new PinotConfiguration(discovered), SECRETS)), "jwks_uri");
  }

  @Test
  public void testGoogleHandler() {
    Map<String, Object> base = new HashMap<>();
    base.put("client.ids", "123-abc.apps.googleusercontent.com");
    checkUrlSetting(base, "jwks.url", "/certs", config -> new JwtTokenHandler().init(new SimpleHandlerContext(
        "google", GoogleHandlerPreset.toJwtConfig(new PinotConfiguration(config)), SECRETS)));
  }

  private static Map<String, Object> introspection() {
    Map<String, Object> config = new HashMap<>();
    config.put("client.id", "pinot");
    config.put("client.secret.alias", "pinot.introspection.secret");
    config.put("audiences", "pinot");
    return config;
  }

  @Test
  public void testIntrospectionHandler() {
    checkUrlSetting(introspection(), "introspection.url", "/introspect", config -> new IntrospectionTokenHandler()
        .init(new SimpleHandlerContext("kc", new PinotConfiguration(config), SECRETS)));

    Map<String, Object> discovery = introspection();
    discovery.put("issuer", "http://idp.example.com");
    assertRefused(() -> new IntrospectionTokenHandler().init(
        new SimpleHandlerContext("kc", new PinotConfiguration(discovery), SECRETS)), "discovery");
    Map<String, Object> discovered = introspection();
    discovered.put("issuer", _base + "/idp");
    discovered.put("allow.insecure", "true");
    assertRefused(() -> new IntrospectionTokenHandler().init(
        new SimpleHandlerContext("kc", new PinotConfiguration(discovered), SECRETS)), "introspection_endpoint");
  }

  private static Map<String, Object> httpHandler() {
    Map<String, Object> config = new HashMap<>();
    config.put("request.url", "https://idm.example.com/v1/token/validate");
    config.put("request.header.auth", "Authorization: Bearer ${token}");
    config.put("map.user", "$.user");
    config.put("audiences", "pinot");
    config.put("map.audience", "$.aud");
    return config;
  }

  @Test
  public void testHttpHandler() {
    Consumer<Map<String, Object>> init = config -> new HttpTokenHandler().init(
        new SimpleHandlerContext("idm", new PinotConfiguration(config), SECRETS));
    checkUrlSetting(httpHandler(), "request.url", "/v1/token/validate", init);
    Map<String, Object> enrich = httpHandler();
    enrich.put("enrich.map.groups", "$.groups");
    checkUrlSetting(enrich, "enrich.url", "/v1/users/${user}/groups", init);
  }

  @Test
  public void testClientCredentialsSource() {
    Map<String, Object> base = new HashMap<>();
    base.put("source", "client_credentials");
    base.put("client.id", "pinot-service");
    base.put("client.secret", "s3cret");
    checkUrlSetting(base, "token.url", "/token", ProviderHttpsTest::newTokenSource);

    Map<String, Object> discovery = new HashMap<>(base);
    discovery.put("issuer", "http://idp.example.com");
    assertRefused(() -> newTokenSource(discovery), "discovery");
    Map<String, Object> discovered = new HashMap<>(base);
    discovered.put("issuer", _base + "/idp");
    discovered.put("allow.insecure", "true");
    assertRefused(() -> newTokenSource(discovered), "token_endpoint");
  }

  @Test
  public void testHttpSource() {
    Map<String, Object> base = new HashMap<>();
    base.put("source", "http");
    base.put("client.id", "pinot-service");
    base.put("map.token", "$.token");
    checkUrlSetting(base, "request.url", "/token", ProviderHttpsTest::newTokenSource);
  }

  @Test
  public void testGoogleServiceAccountSource()
      throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    String pem = "-----BEGIN PRIVATE KEY-----\\n" + Base64.getEncoder().encodeToString(
        generator.generateKeyPair().getPrivate().getEncoded()) + "\\n-----END PRIVATE KEY-----\\n";
    File keyFile = File.createTempFile("service-account", ".json");
    keyFile.deleteOnExit();
    Files.writeString(keyFile.toPath(), "{\"type\":\"service_account\",\"client_email\":"
        + "\"pinot@proj.iam.gserviceaccount.com\",\"private_key\":\"" + pem + "\"}");
    Map<String, Object> base = new HashMap<>();
    base.put("source", "google_service_account");
    base.put("credentials.file", keyFile.getAbsolutePath());
    base.put("target.audience", "pinot-client");
    checkUrlSetting(base, "token.url", "/token", ProviderHttpsTest::newTokenSource);
  }

  private static void newTokenSource(Map<String, Object> config) {
    Map<String, String> settings = new HashMap<>();
    config.forEach((key, value) -> settings.put(key, String.valueOf(value)));
    OAuthAuthProvider.newTokenSource(settings).close();
  }
}
