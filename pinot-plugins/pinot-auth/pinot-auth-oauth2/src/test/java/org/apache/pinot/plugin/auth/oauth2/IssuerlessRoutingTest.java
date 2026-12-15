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
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.pinot.plugin.auth.spi.AuthCredential;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// Opaque tokens with several handlers that take them: a token one provider rejects goes on to the next handler, a
/// token every provider rejects is refused, and a provider failure refuses the token at once (never accepts it).
public class IssuerlessRoutingTest {
  private static final SecretResolver SECRETS = alias -> "s3cret".toCharArray();

  private HttpServer _server;
  private String _base;
  /// Status each provider answers with, by provider name; 200 answers by the token's prefix.
  private final Map<String, Integer> _status = new ConcurrentHashMap<>();
  private final Map<String, AtomicInteger> _calls = new ConcurrentHashMap<>();

  @BeforeClass
  public void start()
      throws IOException {
    _server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    _server.setExecutor(Executors.newCachedThreadPool());
    _base = "http://127.0.0.1:" + _server.getAddress().getPort();
    for (String provider : new String[]{"a", "b"}) {
      _server.createContext("/" + provider + "/introspect", exchange -> introspect(provider, exchange));
    }
    _server.start();
  }

  @AfterClass
  public void stop() {
    _server.stop(0);
  }

  @BeforeMethod
  public void reset() {
    _status.clear();
    _calls.clear();
  }

  /// Provider `p` knows the tokens `p-<user>` and answers "not active" for any other token.
  private void introspect(String provider, HttpExchange exchange)
      throws IOException {
    _calls.computeIfAbsent(provider, p -> new AtomicInteger()).incrementAndGet();
    String body = URLDecoder.decode(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8),
        StandardCharsets.UTF_8);
    String token = body.substring(body.indexOf("token=") + 6, body.indexOf('&'));
    int status = _status.getOrDefault(provider, 200);
    String answer = token.startsWith(provider + "-")
        ? "{\"active\":true,\"username\":\"" + token.substring(2) + "\",\"aud\":\"pinot\",\"exp\":"
        + (Instant.now().getEpochSecond() + 300) + "}" : "{\"active\":false}";
    byte[] bytes = (status == 200 ? answer : "{}").getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(status, bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }

  private OAuth2Authenticator authenticator() {
    Map<String, Object> props = new HashMap<>();
    props.put("handlers", "a,b");
    for (String name : new String[]{"a", "b"}) {
      String prefix = "handler." + name + ".";
      props.put(prefix + "type", "introspection");
      props.put(prefix + "introspection.url", _base + "/" + name + "/introspect");
      props.put(prefix + "client.id", "pinot");
      props.put(prefix + "client.secret.alias", "secret");
      props.put(prefix + "audiences", "pinot");
      props.put(prefix + "http.timeout.ms", "2000");
      // The mock providers are plain http
      props.put(prefix + "allow.insecure", "true");
    }
    OAuth2Authenticator authenticator = new OAuth2Authenticator();
    authenticator.init(new PinotConfiguration(props), SECRETS);
    return authenticator;
  }

  private static PinotPrincipal auth(OAuth2Authenticator authenticator, String token) {
    return authenticator.authenticate(AuthCredential.parse("Bearer " + token));
  }

  private int calls(String provider) {
    AtomicInteger calls = _calls.get(provider);
    return calls == null ? 0 : calls.get();
  }

  @Test
  public void testTokensOfEitherProviderAreAccepted() {
    OAuth2Authenticator authenticator = authenticator();
    try {
      assertEquals(auth(authenticator, "a-alice").getUser(), "alice");
      assertEquals(auth(authenticator, "a-alice").getClaims().get("handler"), "a");
      // Rejected by a ("not active"), accepted by b
      PinotPrincipal bob = auth(authenticator, "b-bob");
      assertEquals(bob.getUser(), "bob");
      assertEquals(bob.getClaims().get("handler"), "b");
      // a caches its rejection for itself only: the token is still accepted by b, and neither provider is asked again
      int callsA = calls("a");
      int callsB = calls("b");
      assertEquals(auth(authenticator, "b-bob").getUser(), "bob");
      assertEquals(calls("a"), callsA);
      assertEquals(calls("b"), callsB);
    } finally {
      authenticator.close();
    }
  }

  @Test
  public void testTokenEveryProviderRejectsIsRefused() {
    OAuth2Authenticator authenticator = authenticator();
    try {
      AuthenticationException e = expectThrows(AuthenticationException.class, () -> auth(authenticator, "c-carol"));
      assertTrue(e.getMessage().contains("Invalid token (a): not active"), e.getMessage());
      assertEquals(calls("a"), 1);
      assertEquals(calls("b"), 1);
    } finally {
      authenticator.close();
    }
  }

  @Test
  public void testProviderFailureRefusesAtOnce() {
    OAuth2Authenticator authenticator = authenticator();
    try {
      // a is down: a token b would accept is refused, b is not asked
      _status.put("a", 503);
      AuthenticationException e = expectThrows(AuthenticationException.class, () -> auth(authenticator, "b-bob"));
      assertTrue(e.getMessage().contains("Identity provider unavailable for a"), e.getMessage());
      assertEquals(calls("b"), 0);
      // b is down: a token only b could accept is refused, never accepted
      _status.clear();
      _status.put("b", 503);
      e = expectThrows(AuthenticationException.class, () -> auth(authenticator, "b-dave"));
      assertTrue(e.getMessage().contains("Identity provider unavailable for b"), e.getMessage());
      // Both back: failures were not cached
      _status.clear();
      assertEquals(auth(authenticator, "b-dave").getUser(), "dave");
    } finally {
      authenticator.close();
    }
  }
}
