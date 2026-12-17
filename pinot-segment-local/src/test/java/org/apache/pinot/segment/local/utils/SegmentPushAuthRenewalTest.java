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
package org.apache.pinot.segment.local.utils;

import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.io.FileUtils;
import org.apache.pinot.common.auth.AuthConfig;
import org.apache.pinot.common.auth.AuthProviderUtils;
import org.apache.pinot.spi.auth.AuthProvider;
import org.apache.pinot.spi.filesystem.LocalPinotFS;
import org.apache.pinot.spi.ingestion.batch.spec.Constants;
import org.apache.pinot.spi.ingestion.batch.spec.PinotClusterSpec;
import org.apache.pinot.spi.ingestion.batch.spec.PushJobSpec;
import org.apache.pinot.spi.ingestion.batch.spec.SegmentGenerationJobSpec;
import org.apache.pinot.spi.ingestion.batch.spec.TableSpec;
import org.apache.pinot.spi.utils.retry.RetriableOperationException;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.yaml.snakeyaml.Yaml;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// Ingestion jobs with an `authConfig` send the credential that is current at each request, so a long push keeps
/// working after its first token expired; jobs with a fixed `authToken` behave as before.
public class SegmentPushAuthRenewalTest {
  private HttpServer _controller;
  private final List<String> _authorizations = new CopyOnWriteArrayList<>();

  /// A provider whose credential changes on every request, standing in for renewed OAuth 2.0 tokens.
  public static class RotatingAuthProvider implements AuthProvider {
    static final AtomicInteger ISSUED = new AtomicInteger();

    public RotatingAuthProvider(AuthConfig authConfig) {
    }

    @Override
    public Map<String, Object> getRequestHeaders() {
      return Map.of("Authorization", getTaskToken());
    }

    @Override
    public String getTaskToken() {
      return "Bearer token-" + ISSUED.incrementAndGet();
    }
  }

  /// A provider whose token the controller may revoke before its expiry, standing in for OAuth 2.0 tokens cached per
  /// process: every instance sends the current token, and [#onUnauthorized()] drops it so that the next one is new.
  public static class RevocableAuthProvider implements AuthProvider {
    static final AtomicInteger GENERATION = new AtomicInteger(1);
    static final AtomicInteger RENEWALS = new AtomicInteger();
    static volatile boolean _renewable = true;

    public RevocableAuthProvider(AuthConfig authConfig) {
    }

    @Override
    public Map<String, Object> getRequestHeaders() {
      return Map.of("Authorization", getTaskToken());
    }

    @Override
    public String getTaskToken() {
      return "Bearer gen-" + GENERATION.get();
    }

    @Override
    public boolean onUnauthorized() {
      RENEWALS.incrementAndGet();
      if (!_renewable) {
        return false;
      }
      GENERATION.incrementAndGet();
      return true;
    }
  }

  private final List<Integer> _bodySizes = new CopyOnWriteArrayList<>();
  private final Set<String> _revoked = ConcurrentHashMap.newKeySet();
  private volatile boolean _rejectAll;
  private File _dir;

  @BeforeClass
  public void start()
      throws IOException {
    _dir = Files.createTempDirectory("segment-push-auth").toFile();
    _controller = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    _controller.createContext("/", exchange -> {
      String authorization = String.valueOf(exchange.getRequestHeaders().getFirst("Authorization"));
      _authorizations.add(authorization);
      _bodySizes.add(exchange.getRequestBody().readAllBytes().length);
      boolean rejected = _rejectAll || _revoked.contains(authorization);
      byte[] body =
          (rejected ? "{\"error\":\"invalid token\"}" : "{\"status\":\"ok\"}").getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(rejected ? 401 : 200, body.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    });
    _controller.start();
  }

  @AfterClass
  public void stop() {
    _controller.stop(0);
    FileUtils.deleteQuietly(_dir);
  }

  @BeforeMethod
  public void reset() {
    _authorizations.clear();
    _bodySizes.clear();
    _revoked.clear();
    _rejectAll = false;
    RotatingAuthProvider.ISSUED.set(0);
    RevocableAuthProvider.GENERATION.set(1);
    RevocableAuthProvider.RENEWALS.set(0);
    RevocableAuthProvider._renewable = true;
  }

  private SegmentGenerationJobSpec revocableSpec() {
    SegmentGenerationJobSpec spec = spec();
    spec.setAuthConfig(Map.of("provider.class", RevocableAuthProvider.class.getName()));
    return spec;
  }

  /// A token revoked before its expiry is dropped on the controller's 401 and the request is sent once more with a
  /// new token; later requests carry the new token.
  @Test
  public void testRevokedTokenIsRenewed()
      throws Exception {
    _revoked.add("Bearer gen-1");
    SegmentPushUtils.sendSegmentUris(revocableSpec(),
        List.of("file:///tmp/orders_0.tar.gz", "file:///tmp/orders_1.tar.gz"));
    assertEquals(_authorizations, List.of("Bearer gen-1", "Bearer gen-2", "Bearer gen-2"));
    assertEquals(RevocableAuthProvider.RENEWALS.get(), 1);
  }

  /// A tar push retried with a renewed token sends the whole segment again.
  @Test
  public void testTarPushResendsTheSegment()
      throws Exception {
    File tar = new File(_dir, "orders_0.tar.gz");
    byte[] content = new byte[10_000];
    Arrays.fill(content, (byte) 7);
    Files.write(tar.toPath(), content);
    _revoked.add("Bearer gen-1");
    SegmentPushUtils.pushSegments(revocableSpec(), new LocalPinotFS(), List.of(tar.getAbsolutePath()));
    assertEquals(_authorizations, List.of("Bearer gen-1", "Bearer gen-2"));
    assertTrue(_bodySizes.get(1) >= content.length, _bodySizes.toString());
  }

  /// Metadata push takes the same path.
  @Test
  public void testMetadataPushRenewsTheToken()
      throws Exception {
    File tar = new File(_dir, "orders_2.tar.gz");
    Files.write(tar.toPath(), new byte[100]);
    Files.write(new File(_dir, "orders_2" + Constants.METADATA_TAR_GZ_FILE_EXT).toPath(), new byte[100]);
    SegmentGenerationJobSpec spec = revocableSpec();
    PushJobSpec pushJobSpec = new PushJobSpec();
    pushJobSpec.setPreferMetadataTarGz(true);
    spec.setPushJobSpec(pushJobSpec);
    _revoked.add("Bearer gen-1");
    SegmentPushUtils.sendSegmentUriAndMetadata(spec, new LocalPinotFS(),
        Map.of("file:///deepstore/orders_2.tar.gz", tar.getAbsolutePath()));
    assertEquals(_authorizations, List.of("Bearer gen-1", "Bearer gen-2"));
  }

  /// One renewal per request: a controller that keeps answering 401 fails the push after the second request.
  @Test
  public void testRenewalIsBounded() {
    _rejectAll = true;
    expectThrows(RetriableOperationException.class,
        () -> SegmentPushUtils.sendSegmentUris(revocableSpec(), List.of("file:///tmp/orders_0.tar.gz")));
    assertEquals(_authorizations, List.of("Bearer gen-1", "Bearer gen-2"));
    assertEquals(RevocableAuthProvider.RENEWALS.get(), 1);
  }

  /// A provider that cannot renew its credential (or a fixed token) fails on the first 401, as before.
  @Test
  public void testNoRetryWithoutRenewal() {
    RevocableAuthProvider._renewable = false;
    _revoked.add("Bearer gen-1");
    expectThrows(RetriableOperationException.class,
        () -> SegmentPushUtils.sendSegmentUris(revocableSpec(), List.of("file:///tmp/orders_0.tar.gz")));
    assertEquals(_authorizations, List.of("Bearer gen-1"));

    _authorizations.clear();
    _rejectAll = true;
    SegmentGenerationJobSpec fixed = spec();
    fixed.setAuthToken("Basic YWRtaW46d3Jvbmc=");
    expectThrows(RetriableOperationException.class,
        () -> SegmentPushUtils.sendSegmentUris(fixed, List.of("file:///tmp/orders_0.tar.gz")));
    assertEquals(_authorizations, List.of("Basic YWRtaW46d3Jvbmc="));
  }

  private SegmentGenerationJobSpec spec() {
    SegmentGenerationJobSpec spec = new SegmentGenerationJobSpec();
    TableSpec tableSpec = new TableSpec();
    tableSpec.setTableName("orders");
    spec.setTableSpec(tableSpec);
    PinotClusterSpec cluster = new PinotClusterSpec();
    cluster.setControllerURI("http://127.0.0.1:" + _controller.getAddress().getPort());
    spec.setPinotClusterSpecs(new PinotClusterSpec[]{cluster});
    return spec;
  }

  @Test
  public void testEveryRequestCarriesTheCurrentCredential()
      throws Exception {
    SegmentGenerationJobSpec spec = spec();
    spec.setAuthConfig(Map.of("provider.class", RotatingAuthProvider.class.getName()));
    SegmentPushUtils.sendSegmentUris(spec, List.of("file:///tmp/orders_0.tar.gz", "file:///tmp/orders_1.tar.gz"));
    assertEquals(_authorizations.size(), 2);
    assertTrue(_authorizations.get(0).startsWith("Bearer token-"), _authorizations.toString());
    assertTrue(_authorizations.get(1).startsWith("Bearer token-"), _authorizations.toString());
    assertTrue(!_authorizations.get(0).equals(_authorizations.get(1)), _authorizations.toString());
    assertTrue(AuthProviderUtils.currentAuthToken(spec).startsWith("Bearer token-"));
  }

  @Test
  public void testFixedTokenIsUnchanged()
      throws Exception {
    SegmentGenerationJobSpec spec = spec();
    spec.setAuthToken("Basic YWRtaW46dmVyeXNlY3JldA==");
    SegmentPushUtils.sendSegmentUris(spec, List.of("file:///tmp/orders_0.tar.gz", "file:///tmp/orders_1.tar.gz"));
    assertEquals(_authorizations, List.of("Basic YWRtaW46dmVyeXNlY3JldA==", "Basic YWRtaW46dmVyeXNlY3JldA=="));
    assertEquals(AuthProviderUtils.currentAuthToken(spec), "Basic YWRtaW46dmVyeXNlY3JldA==");
  }

  @Test
  public void testAuthConfigInTheJobSpecYaml() {
    String yaml = String.join("\n",
        "jobType: SegmentCreationAndTarPush",
        "authConfig:",
        "  provider.class: org.apache.pinot.plugin.auth.oauth2.OAuthAuthProvider",
        "  source: client_credentials",
        "  token.url: https://idp.example.com/oauth2/token",
        "  client.id: pinot-ingestion",
        "  client.secret: from-the-environment");
    SegmentGenerationJobSpec spec = new Yaml().loadAs(yaml, SegmentGenerationJobSpec.class);
    assertEquals(spec.getAuthConfig().get("provider.class"), "org.apache.pinot.plugin.auth.oauth2.OAuthAuthProvider");
    assertEquals(spec.getAuthConfig().get("client.id"), "pinot-ingestion");
  }
}
