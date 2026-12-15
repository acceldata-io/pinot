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
package org.apache.pinot.perf;

import com.google.common.collect.ArrayListMultimap;
import com.google.common.collect.Multimap;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.broker.broker.PinotAuthAccessControlFactory;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;

/// The broker's access-control calls for one single-stage query (entry check, table check, row filters), each query
/// with its own request identity, a Google-like RS256 JWT (jwt handler) and native rules with a row filter.
@State(Scope.Benchmark)
@Fork(1)
@Warmup(iterations = 3, time = 2)
@Measurement(iterations = 5, time = 2)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class BenchmarkBrokerQueryAuth {
  private static final int TOKENS = 64;  // a few clients, each reusing its token (as in the cluster benchmark)
  private HttpServer _server;
  private AccessControl _accessControl;
  private String[] _headers;

  @State(Scope.Thread)
  public static class Cursor {
    int _next;
  }

  @Setup(Level.Trial)
  public void setUp()
      throws Exception {
    RSAKey key = new RSAKeyGenerator(2048).keyID("k1").generate();
    String keySet = new JWKSet(key.toPublicJWK()).toString();
    _server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    String issuer = "http://127.0.0.1:" + _server.getAddress().getPort() + "/realms/bench";
    _server.createContext("/realms/bench/certs", ex -> {
      byte[] b = keySet.getBytes(StandardCharsets.UTF_8);
      ex.sendResponseHeaders(200, b.length);
      try (OutputStream o = ex.getResponseBody()) {
        o.write(b);
      }
    });
    _server.start();
    Map<String, Object> s = new HashMap<>();
    s.put("pinot.auth.method", "oauth2");
    s.put("pinot.auth.oauth2.handlers", "bench");
    s.put("pinot.auth.oauth2.handler.bench.type", "jwt");
    s.put("pinot.auth.oauth2.handler.bench.issuer", issuer);
    s.put("pinot.auth.oauth2.handler.bench.audiences", "pinot");
    s.put("pinot.auth.oauth2.handler.bench.jwks.url", issuer + "/certs");
    // The benchmark's key server is plain http on the loopback interface
    s.put("pinot.auth.oauth2.handler.bench.allow.insecure", "true");
    s.put("pinot.authz.mode", "native");
    s.put("pinot.authz.native.rules", "analysts");
    s.put("pinot.authz.native.rule.analysts.groups", "analysts");
    s.put("pinot.authz.native.rule.analysts.permissions", "READ");
    s.put("pinot.authz.native.rule.analysts.tables", "orders");
    s.put("pinot.authz.native.rule.analysts.rowFilter.orders", "region = 'south'");
    s.put("pinot.broker.enable.row.column.level.auth", "true");
    PinotAuthAccessControlFactory factory = new PinotAuthAccessControlFactory();
    factory.init(new PinotConfiguration(s));
    _accessControl = factory.create();
    long exp = System.currentTimeMillis() + 7_200_000;
    _headers = new String[TOKENS];
    for (int i = 0; i < TOKENS; i++) {
      SignedJWT t = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(),
          new JWTClaimsSet.Builder().issuer(issuer).audience("pinot").subject("user" + i)
              .claim("groups", List.of("analysts")).jwtID("j" + i).issueTime(new Date())
              .expirationTime(new Date(exp)).build());
      t.sign(new RSASSASigner(key));
      _headers[i] = "Bearer " + t.serialize();
    }
    for (String h : _headers) {
      query(h);
    }
  }

  private Object query(String header) {
    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    Multimap<String, String> m = ArrayListMultimap.create();
    m.put("authorization", header);
    identity.setHttpHeaders(m);
    if (!_accessControl.authorize(identity).hasAccess()) {
      throw new IllegalStateException("entry");
    }
    if (!_accessControl.authorize(identity, Set.of("orders")).hasAccess()) {
      throw new IllegalStateException("table");
    }
    return _accessControl.getRowColFilters(identity, "orders");
  }

  @Benchmark
  public Object querySequence(Cursor c) {
    int i = c._next;
    c._next = i + 1 == TOKENS ? 0 : i + 1;
    return query(_headers[i]);
  }

  @TearDown(Level.Trial)
  public void tearDown() {
    _server.stop(0);
  }
}
