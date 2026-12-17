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
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.pinot.common.auth.AuthConfig;
import org.apache.pinot.common.exception.HttpErrorStatusException;
import org.apache.pinot.spi.auth.AuthProvider;
import org.apache.pinot.spi.ingestion.batch.spec.PinotClusterSpec;
import org.apache.pinot.spi.ingestion.batch.spec.SegmentGenerationJobSpec;
import org.apache.pinot.spi.ingestion.batch.spec.TableSpec;
import org.apache.pinot.spi.utils.retry.RetriableOperationException;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// Consistent push (start / end / revert of segment replacement) renews a credential the controller rejects with 401
/// and sends the request once more, like segment push does; so does the listing of the segments to replace.
public class ConsistentPushAuthRenewalTest {
  /// A provider whose token the controller may revoke before its expiry: [#onUnauthorized()] drops it so that the
  /// next request carries a new one.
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

  private HttpServer _controller;
  /// "<operation> <Authorization>" per request, operation = the last path segment
  private final List<String> _requests = new CopyOnWriteArrayList<>();
  private final Set<String> _revoked = ConcurrentHashMap.newKeySet();
  private volatile boolean _rejectAll;

  @BeforeClass
  public void start()
      throws IOException {
    _controller = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    _controller.createContext("/", exchange -> {
      String path = exchange.getRequestURI().getPath();
      String operation = path.substring(path.lastIndexOf('/') + 1);
      String authorization = String.valueOf(exchange.getRequestHeaders().getFirst("Authorization"));
      _requests.add(operation + " " + authorization);
      exchange.getRequestBody().readAllBytes();
      boolean rejected = _rejectAll || _revoked.contains(authorization);
      String answer = rejected ? "{\"error\":\"invalid token\"}"
          : operation.equals("startReplaceSegments") ? "{\"segmentLineageEntryId\":\"lineage-1\"}"
          : operation.equals("orders") ? "[{\"OFFLINE\":[\"orders_old\"]}]" : "{}";
      byte[] body = answer.getBytes(StandardCharsets.UTF_8);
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
  }

  @BeforeMethod
  public void reset() {
    _requests.clear();
    _revoked.clear();
    _rejectAll = false;
    RevocableAuthProvider.GENERATION.set(1);
    RevocableAuthProvider.RENEWALS.set(0);
    RevocableAuthProvider._renewable = true;
  }

  private URI controllerUri() {
    return URI.create("http://127.0.0.1:" + _controller.getAddress().getPort());
  }

  private SegmentGenerationJobSpec spec() {
    SegmentGenerationJobSpec spec = new SegmentGenerationJobSpec();
    TableSpec tableSpec = new TableSpec();
    tableSpec.setTableName("orders");
    spec.setTableSpec(tableSpec);
    PinotClusterSpec cluster = new PinotClusterSpec();
    cluster.setControllerURI(controllerUri().toString());
    spec.setPinotClusterSpecs(new PinotClusterSpec[]{cluster});
    spec.setAuthConfig(Map.of("provider.class", RevocableAuthProvider.class.getName()));
    return spec;
  }

  /// Start and end of the replacement: a revoked token is renewed on the 401 and each request is sent once more.
  @Test
  public void testStartAndEndRenewARevokedToken()
      throws Exception {
    SegmentGenerationJobSpec spec = spec();
    _revoked.add("Bearer gen-1");
    Map<URI, String> lineage = ConsistentDataPushUtils.startReplaceSegments(spec,
        Map.of(controllerUri(), List.of("orders_old")), List.of("orders_new"));
    assertEquals(lineage, Map.of(controllerUri(), "lineage-1"));
    assertEquals(_requests, List.of("startReplaceSegments Bearer gen-1", "startReplaceSegments Bearer gen-2"));

    _requests.clear();
    _revoked.add("Bearer gen-2");
    ConsistentDataPushUtils.endReplaceSegments(spec, lineage);
    assertEquals(_requests, List.of("endReplaceSegments Bearer gen-2", "endReplaceSegments Bearer gen-3"));
    assertEquals(RevocableAuthProvider.RENEWALS.get(), 2);
  }

  /// Listing the segments to replace: the controller's 401 is not retried with the same token (the client used to
  /// swallow it and retry five times with back-off); the token is renewed and the listing sent once more.
  @Test
  public void testSegmentListRenewsARevokedToken()
      throws Exception {
    _revoked.add("Bearer gen-1");
    Map<URI, List<String>> segments = ConsistentDataPushUtils.getSegmentsToReplace(spec(), "orders");
    assertEquals(segments, Map.of(controllerUri(), List.of("orders_old")));
    assertEquals(_requests, List.of("orders Bearer gen-1", "orders Bearer gen-2"));

    // Bounded: a controller that keeps answering 401 fails the listing after the second request, with the 401
    _requests.clear();
    _rejectAll = true;
    HttpErrorStatusException e = expectThrows(HttpErrorStatusException.class,
        () -> ConsistentDataPushUtils.getSegmentsToReplace(spec(), "orders"));
    assertEquals(e.getStatusCode(), 401);
    assertEquals(_requests, List.of("orders Bearer gen-2", "orders Bearer gen-3"));
  }

  /// The best-effort revert of the lineage entry after a failed push takes the same path.
  @Test
  public void testRevertRenewsARevokedToken() {
    _revoked.add("Bearer gen-1");
    ConsistentDataPushUtils.handleUploadException(spec(), Map.of(controllerUri(), "lineage-1"),
        new IllegalStateException("push failed"));
    assertEquals(_requests, List.of("revertReplaceSegments Bearer gen-1", "revertReplaceSegments Bearer gen-2"));
  }

  /// One renewal per request: a controller that keeps answering 401 fails the call after the second request, and a
  /// provider that cannot renew fails on the first 401.
  @Test
  public void testRenewalIsBounded() {
    _rejectAll = true;
    RetriableOperationException e = expectThrows(RetriableOperationException.class,
        () -> ConsistentDataPushUtils.endReplaceSegments(spec(), Map.of(controllerUri(), "lineage-1")));
    assertTrue(e.getMessage().contains("401"), e.getMessage());
    assertEquals(_requests, List.of("endReplaceSegments Bearer gen-1", "endReplaceSegments Bearer gen-2"));
    assertEquals(RevocableAuthProvider.RENEWALS.get(), 1);

    _requests.clear();
    RevocableAuthProvider._renewable = false;
    expectThrows(RetriableOperationException.class, () -> ConsistentDataPushUtils.startReplaceSegments(spec(),
        Map.of(controllerUri(), List.of()), List.of("orders_new")));
    assertEquals(_requests, List.of("startReplaceSegments Bearer gen-2"));
  }
}
