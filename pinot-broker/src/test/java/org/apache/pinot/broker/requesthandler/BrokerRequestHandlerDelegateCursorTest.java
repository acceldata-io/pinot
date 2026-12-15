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

import com.google.common.collect.ArrayListMultimap;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.broker.broker.AccessControlFactory;
import org.apache.pinot.common.cursors.AbstractResponseStore;
import org.apache.pinot.common.metrics.BrokerMetrics;
import org.apache.pinot.common.response.CursorResponse;
import org.apache.pinot.common.response.broker.BrokerResponseNative;
import org.apache.pinot.common.response.broker.CursorResponseNative;
import org.apache.pinot.common.response.broker.ResultTable;
import org.apache.pinot.common.utils.DataSchema;
import org.apache.pinot.common.utils.request.RequestUtils;
import org.apache.pinot.spi.auth.broker.RequesterIdentity;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.trace.DefaultRequestContext;
import org.apache.pinot.sql.parsers.SqlNodeAndOptions;
import org.testng.annotations.Test;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;


/// The broker records the principal that ran a cursor query with its stored results.
public class BrokerRequestHandlerDelegateCursorTest {

  /// Keeps stored responses in memory.
  private static class InMemoryResponseStore extends AbstractResponseStore {
    final Map<String, CursorResponse> _responses = new HashMap<>();
    final Map<String, ResultTable> _resultTables = new HashMap<>();

    InMemoryResponseStore() {
      init("localhost", 8099, "broker", mock(BrokerMetrics.class), "1h");
    }

    @Override
    public void init(PinotConfiguration config, String brokerHost, int brokerPort, String brokerId,
        BrokerMetrics brokerMetrics, String expirationTime) {
    }

    @Override
    public String getType() {
      return "memory";
    }

    @Override
    protected void writeResponse(String requestId, CursorResponse response) {
      _responses.put(requestId, response);
    }

    @Override
    protected long writeResultTable(String requestId, ResultTable resultTable) {
      _resultTables.put(requestId, resultTable);
      return 0;
    }

    @Override
    public CursorResponse readResponse(String requestId) {
      return _responses.get(requestId);
    }

    @Override
    protected ResultTable readResultTable(String requestId, int offset, int numRows) {
      ResultTable resultTable = _resultTables.get(requestId);
      List<Object[]> rows = resultTable.getRows();
      return new ResultTable(resultTable.getDataSchema(),
          new ArrayList<>(rows.subList(offset, Math.min(rows.size(), offset + numRows))));
    }

    @Override
    protected boolean deleteResponseImpl(String requestId) {
      return _responses.remove(requestId) != null;
    }

    @Override
    public boolean exists(String requestId) {
      return _responses.containsKey(requestId);
    }

    @Override
    public Collection<String> getAllStoredRequestIds() {
      return _responses.keySet();
    }
  }

  /// Names the principal after the bearer token.
  private static AccessControlFactory namingAccessControlFactory() {
    AccessControl accessControl = new AccessControl() {
      @Override
      public String getPrincipalName(RequesterIdentity requesterIdentity) {
        return ((HttpRequesterIdentity) requesterIdentity).getHttpHeaders().get("authorization").iterator().next()
            .substring("Bearer ".length());
      }
    };
    return new AccessControlFactory() {
      @Override
      public AccessControl create() {
        return accessControl;
      }
    };
  }

  private static RequesterIdentity identity(String user) {
    HttpRequesterIdentity identity = new HttpRequesterIdentity();
    ArrayListMultimap<String, String> headers = ArrayListMultimap.create();
    headers.put("authorization", "Bearer " + user);
    identity.setHttpHeaders(headers);
    return identity;
  }

  private static CursorResponse runCursorQuery(InMemoryResponseStore store,
      AccessControlFactory accessControlFactory)
      throws Exception {
    BrokerResponseNative brokerResponse = new BrokerResponseNative();
    brokerResponse.setRequestId("123");
    brokerResponse.setResultTable(new ResultTable(
        new DataSchema(new String[]{"c"}, new DataSchema.ColumnDataType[]{DataSchema.ColumnDataType.INT}),
        List.<Object[]>of(new Object[]{1}, new Object[]{2})));
    brokerResponse.setNumRowsResultSet(2);
    BaseSingleStageBrokerRequestHandler singleStage = mock(BaseSingleStageBrokerRequestHandler.class);
    when(singleStage.handleRequest(any(), any(), any(), any(), any())).thenReturn(brokerResponse);
    BrokerRequestHandlerDelegate delegate =
        accessControlFactory != null ? new BrokerRequestHandlerDelegate(singleStage, null, null, store,
            accessControlFactory) : new BrokerRequestHandlerDelegate(singleStage, null, null, store);
    SqlNodeAndOptions sqlNodeAndOptions =
        RequestUtils.parseQuery("SET getCursor = true; SET cursorNumRows = 1; SELECT c FROM myTable");
    delegate.handleRequest(null, sqlNodeAndOptions, identity("alice"), new DefaultRequestContext(), null);
    return store.readResponse("123");
  }

  @Test
  public void testCursorResultsRecordTheRequester()
      throws Exception {
    InMemoryResponseStore store = new InMemoryResponseStore();
    assertEquals(runCursorQuery(store, namingAccessControlFactory()).getRequesterPrincipal(), "alice");
  }

  @Test
  public void testCursorResultsWithoutAccessControlHaveNoOwner()
      throws Exception {
    InMemoryResponseStore store = new InMemoryResponseStore();
    assertNull(runCursorQuery(store, null).getRequesterPrincipal());
    // An access control that does not name principals keeps results without an owner
    AccessControl unnamed = new AccessControl() {
    };
    InMemoryResponseStore otherStore = new InMemoryResponseStore();
    assertNull(runCursorQuery(otherStore, new AccessControlFactory() {
      @Override
      public AccessControl create() {
        return unnamed;
      }
    }).getRequesterPrincipal());
    assertEquals(store.readResponse("123").getClass(), CursorResponseNative.class);
  }
}
