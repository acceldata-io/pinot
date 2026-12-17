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
package org.apache.pinot.broker.requesthandler;

import io.grpc.Status;
import java.io.IOException;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.pinot.broker.broker.AllowAllAccessControlFactory;
import org.apache.pinot.broker.queryquota.QueryQuotaManager;
import org.apache.pinot.common.auth.AuthConfig;
import org.apache.pinot.common.config.provider.TableCache;
import org.apache.pinot.common.failuredetector.FailureDetector;
import org.apache.pinot.common.metrics.BrokerMetrics;
import org.apache.pinot.common.proto.Server;
import org.apache.pinot.common.request.BrokerRequest;
import org.apache.pinot.core.routing.RoutingManager;
import org.apache.pinot.core.transport.ServerRoutingInstance;
import org.apache.pinot.server.access.GrpcRequesterIdentity;
import org.apache.pinot.spi.accounting.ThreadAccountantUtils;
import org.apache.pinot.spi.auth.AuthProvider;
import org.apache.pinot.spi.config.table.TableType;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.eventlistener.query.BrokerQueryEventListenerFactory;
import org.apache.pinot.spi.query.QueryThreadContext;
import org.apache.pinot.spi.utils.CommonConstants.Broker;
import org.apache.pinot.spi.utils.CommonConstants.Query.Request;
import org.apache.pinot.sql.parsers.CalciteSqlCompiler;
import org.testng.annotations.Test;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.expectThrows;


/// The gRPC queries the broker sends to the servers carry the broker's credential for server calls, where the
/// server's access control reads it.
public class GrpcBrokerRequestHandlerTest {

  @Test
  public void testServerRequestCarriesBrokerCredential() {
    PinotConfiguration config = new PinotConfiguration();
    config.setProperty(Broker.SERVER_ADMIN_AUTH_PREFIX + ".token", "YnJva2VyOnNlY3JldA==");
    Server.ServerRequest request = buildServerRequest(config);

    Map<String, String> metadata = request.getMetadataMap();
    assertEquals(metadata.get("authorization"), "Basic YnJva2VyOnNlY3JldA==");
    // The protocol metadata is unchanged
    assertEquals(metadata.get(Request.MetadataKeys.REQUEST_ID), "7");
    assertEquals(metadata.get(Request.MetadataKeys.BROKER_ID), "testBrokerId");
    // The server's access control reads the credential from the request metadata
    assertEquals(new GrpcRequesterIdentity(metadata).getGrpcMetadata().get("authorization"),
        List.of("Basic YnJva2VyOnNlY3JldA=="));
  }

  @Test
  public void testServerRequestWithoutBrokerCredential() {
    Map<String, String> metadata = buildServerRequest(new PinotConfiguration()).getMetadataMap();
    assertFalse(metadata.containsKey("authorization"));
    assertEquals(metadata.get(Request.MetadataKeys.REQUEST_ID), "7");
  }

  /// A server that refuses the broker's credential (gRPC UNAUTHENTICATED) makes the credential provider renew it
  /// once, so the next query carries a new one; the query itself still fails. Other failures do not renew it.
  @Test
  public void testUnauthenticatedServerAnswerRenewsCredential()
      throws Exception {
    PinotConfiguration config = new PinotConfiguration();
    config.setProperty(Broker.SERVER_ADMIN_AUTH_PREFIX + "." + AuthConfig.PROVIDER_CLASS,
        CountingAuthProvider.class.getName());
    GrpcBrokerRequestHandler requestHandler = newRequestHandler(config);
    try (QueryThreadContext ignore = QueryThreadContext.openForSseTest()) {
      CountingAuthProvider.RENEWALS.set(0);
      expectThrows(IOException.class, () -> reduce(requestHandler, Status.UNAUTHENTICATED));
      assertEquals(CountingAuthProvider.RENEWALS.get(), 1);

      CountingAuthProvider.RENEWALS.set(0);
      expectThrows(IOException.class, () -> reduce(requestHandler, Status.PERMISSION_DENIED));
      expectThrows(IOException.class, () -> reduce(requestHandler, Status.UNAVAILABLE));
      assertEquals(CountingAuthProvider.RENEWALS.get(), 0);
    } finally {
      requestHandler.shutDown();
    }
  }

  private static void reduce(GrpcBrokerRequestHandler requestHandler, Status serverStatus)
      throws Exception {
    @SuppressWarnings("unchecked")
    Iterator<Server.ServerResponse> serverResponses = mock(Iterator.class);
    when(serverResponses.hasNext()).thenThrow(serverStatus.withDescription("refused").asRuntimeException());
    BrokerRequest brokerRequest = CalciteSqlCompiler.compileToBrokerRequest("SELECT * FROM myTable_OFFLINE");
    requestHandler.reduceServerResponses(brokerRequest,
        Map.of(new ServerRoutingInstance("localhost", 8090, TableType.OFFLINE), serverResponses), 10_000L);
  }

  /// A renewable credential provider that counts the renewals.
  public static class CountingAuthProvider implements AuthProvider {
    static final AtomicInteger RENEWALS = new AtomicInteger();

    public CountingAuthProvider(AuthConfig authConfig) {
    }

    @Override
    public Map<String, Object> getRequestHeaders() {
      return Map.of("Authorization", "Bearer token");
    }

    @Override
    public String getTaskToken() {
      return "Bearer token";
    }

    @Override
    public boolean onUnauthorized() {
      RENEWALS.incrementAndGet();
      return true;
    }
  }

  private static GrpcBrokerRequestHandler newRequestHandler(PinotConfiguration config) {
    BrokerMetrics.register(mock(BrokerMetrics.class));
    BrokerQueryEventListenerFactory.init(config);
    return new GrpcBrokerRequestHandler(config, "testBrokerId", new BrokerRequestIdGenerator(),
        mock(RoutingManager.class), new AllowAllAccessControlFactory(), mock(QueryQuotaManager.class),
        mock(TableCache.class), mock(FailureDetector.class), ThreadAccountantUtils.getNoOpAccountant(), null);
  }

  private static Server.ServerRequest buildServerRequest(PinotConfiguration config) {
    GrpcBrokerRequestHandler requestHandler = newRequestHandler(config);
    try {
      BrokerRequest brokerRequest = CalciteSqlCompiler.compileToBrokerRequest("SELECT * FROM myTable_OFFLINE");
      return requestHandler.buildServerRequest(7L, "7", false, brokerRequest, List.of("segment01"));
    } finally {
      requestHandler.shutDown();
    }
  }
}
