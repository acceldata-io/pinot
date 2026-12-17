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

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Predicate;
import javax.annotation.Nullable;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.Response;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.helix.model.InstanceConfig;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.broker.AccessControlFactory;
import org.apache.pinot.broker.broker.AllowAllAccessControlFactory;
import org.apache.pinot.broker.queryquota.QueryQuotaManager;
import org.apache.pinot.broker.routing.manager.BrokerRoutingManager;
import org.apache.pinot.common.config.provider.TableCache;
import org.apache.pinot.common.metrics.BrokerMetrics;
import org.apache.pinot.common.request.BrokerRequest;
import org.apache.pinot.common.request.Expression;
import org.apache.pinot.common.request.PinotQuery;
import org.apache.pinot.common.response.BrokerResponse;
import org.apache.pinot.common.response.broker.BrokerResponseNative;
import org.apache.pinot.common.utils.request.RequestUtils;
import org.apache.pinot.core.routing.RoutingTable;
import org.apache.pinot.core.routing.SegmentsToQuery;
import org.apache.pinot.core.routing.TableRouteInfo;
import org.apache.pinot.core.transport.ServerInstance;
import org.apache.pinot.spi.accounting.ThreadAccountantUtils;
import org.apache.pinot.spi.auth.AuthorizationResult;
import org.apache.pinot.spi.auth.BasicAuthorizationResultImpl;
import org.apache.pinot.spi.auth.TableAuthorizationResult;
import org.apache.pinot.spi.auth.TableRowColAccessResult;
import org.apache.pinot.spi.auth.TableRowColAccessResultImpl;
import org.apache.pinot.spi.auth.broker.RequesterIdentity;
import org.apache.pinot.spi.config.table.TableConfig;
import org.apache.pinot.spi.config.table.TenantConfig;
import org.apache.pinot.spi.data.LogicalTableConfig;
import org.apache.pinot.spi.data.PhysicalTableConfig;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.eventlistener.query.BrokerQueryEventListenerFactory;
import org.apache.pinot.spi.exception.BadQueryRequestException;
import org.apache.pinot.spi.exception.QueryErrorCode;
import org.apache.pinot.spi.trace.LoggerConstants;
import org.apache.pinot.spi.trace.RequestContext;
import org.apache.pinot.spi.utils.CommonConstants;
import org.apache.pinot.spi.utils.CommonConstants.Broker;
import org.apache.pinot.sql.parsers.CalciteSqlParser;
import org.apache.pinot.util.TestUtils;
import org.mockito.Mockito;
import org.slf4j.MDC;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.Test;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;


public class BaseSingleStageBrokerRequestHandlerTest {

  @AfterMethod
  public void cleanupMdc() {
    MDC.clear();
  }

  @Test
  public void testUpdateColumnNames() {
    String query = "SELECT database.my_table.column_name_1st, column_name_2nd from database.my_table";
    PinotQuery pinotQuery = CalciteSqlParser.compileToPinotQuery(query);
    Map<String, String> columnNameMap =
        Map.of("column_name_1st", "column_name_1st", "column_name_2nd", "column_name_2nd");
    BaseSingleStageBrokerRequestHandler.updateColumnNames("database.my_table", pinotQuery, false, columnNameMap);
    Assert.assertEquals(pinotQuery.getSelectList().size(), 2);
    for (Expression expression : pinotQuery.getSelectList()) {
      String columnName = expression.getIdentifier().getName();
      if (columnName.endsWith("column_name_1st")) {
        Assert.assertEquals(columnName, "column_name_1st");
      } else if (columnName.endsWith("column_name_2nd")) {
        Assert.assertEquals(columnName, "column_name_2nd");
      } else {
        Assert.fail("rewritten column name should be column_name_1st or column_name_1st, but is " + columnName);
      }
    }
  }

  @Test
  public void testGetActualColumnNameCaseSensitive() {
    Map<String, String> columnNameMap = new HashMap<>();
    columnNameMap.put("student_name", "student_name");
    String actualColumnName =
        BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "mytable.student_name", columnNameMap,
            false);
    Assert.assertEquals(actualColumnName, "student_name");
    Assert.assertEquals(
        BaseSingleStageBrokerRequestHandler.getActualColumnName("db1.mytable", "db1.mytable.student_name",
            columnNameMap, false), "student_name");
    Assert.assertEquals(
        BaseSingleStageBrokerRequestHandler.getActualColumnName("db1.mytable", "mytable.student_name", columnNameMap,
            false), "student_name");
    boolean exceptionThrown = false;
    try {
      BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "mytable2.student_name", columnNameMap, false);
      Assert.fail("should throw exception if column is not known");
    } catch (BadQueryRequestException ex) {
      exceptionThrown = true;
    }
    Assert.assertTrue(exceptionThrown, "should throw exception if column is not known");
    exceptionThrown = false;
    try {
      BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "MYTABLE.student_name", columnNameMap, false);
      Assert.fail("should throw exception if case sensitive and table name different");
    } catch (BadQueryRequestException ex) {
      exceptionThrown = true;
    }
    Assert.assertTrue(exceptionThrown, "should throw exception if column is not known");
    columnNameMap.put("mytable_student_name", "mytable_student_name");
    String wrongColumnName2 =
        BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "mytable_student_name", columnNameMap,
            false);
    Assert.assertEquals(wrongColumnName2, "mytable_student_name");

    columnNameMap.put("mytable", "mytable");
    String wrongColumnName3 =
        BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "mytable", columnNameMap, false);
    Assert.assertEquals(wrongColumnName3, "mytable");
  }

  @Test
  public void testGetActualColumnNameCaseInSensitive() {
    Map<String, String> columnNameMap = new HashMap<>();
    columnNameMap.put("student_name", "student_name");
    String actualColumnName =
        BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "MYTABLE.student_name", columnNameMap, true);
    Assert.assertEquals(actualColumnName, "student_name");
    Assert.assertEquals(
        BaseSingleStageBrokerRequestHandler.getActualColumnName("db1.MYTABLE", "DB1.mytable.student_name",
            columnNameMap, true), "student_name");
    Assert.assertEquals(
        BaseSingleStageBrokerRequestHandler.getActualColumnName("db1.mytable", "MYTABLE.student_name", columnNameMap,
            true), "student_name");
    boolean exceptionThrown = false;
    try {
      BaseSingleStageBrokerRequestHandler.getActualColumnName("student", "MYTABLE2.student_name", columnNameMap, true);
      Assert.fail("should throw exception if column is not known");
    } catch (BadQueryRequestException ex) {
      exceptionThrown = true;
    }
    Assert.assertTrue(exceptionThrown, "should throw exception if column is not known");
    columnNameMap.put("mytable_student_name", "mytable_student_name");
    String wrongColumnName2 =
        BaseSingleStageBrokerRequestHandler.getActualColumnName("mytable", "MYTABLE_student_name", columnNameMap, true);
    Assert.assertEquals(wrongColumnName2, "mytable_student_name");

    columnNameMap.put("mytable", "mytable");
    String wrongColumnName3 =
        BaseSingleStageBrokerRequestHandler.getActualColumnName("MYTABLE", "mytable", columnNameMap, true);
    Assert.assertEquals(wrongColumnName3, "mytable");
  }

  @Test
  public void testCancelQuery()
      throws Exception {
    String tableName = "myTable_OFFLINE";
    String serviceToken = "server-admin-token";
    AtomicReference<String> receivedAuthorization = new AtomicReference<>();
    HttpServer adminServer = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
    adminServer.createContext("/", exchange -> {
      receivedAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
      exchange.sendResponseHeaders(200, -1);
      exchange.close();
    });
    adminServer.start();

    // Mock pretty much everything until the query can be submitted.
    TableCache tableCache = mock(TableCache.class);
    TableConfig tableCfg = mock(TableConfig.class);
    when(tableCache.getActualTableName(anyString())).thenReturn(tableName);
    TenantConfig tenant = new TenantConfig("tier_BROKER", "tier_SERVER", null);
    when(tableCfg.getTenantConfig()).thenReturn(tenant);
    when(tableCache.getTableConfig(tableName)).thenReturn(tableCfg);
    BrokerRoutingManager routingManager = mock(BrokerRoutingManager.class);
    when(routingManager.routingExists(tableName)).thenReturn(true);
    when(routingManager.getQueryTimeoutMs(tableName)).thenReturn(10000L);
    RoutingTable rt = mock(RoutingTable.class);
    int adminPort = adminServer.getAddress().getPort();
    InstanceConfig serverConfig = new InstanceConfig("Server_localhost_9000");
    serverConfig.setHostName("localhost");
    serverConfig.setPort("9000");
    serverConfig.getRecord().setIntField(CommonConstants.Helix.Instance.ADMIN_PORT_KEY, adminPort);
    when(rt.getServerInstanceToSegmentsMap()).thenReturn(Map.of(new ServerInstance(serverConfig),
        new SegmentsToQuery(List.of("segment01"), List.of())));
    when(routingManager.getRoutingTable(any(), Mockito.anyLong())).thenReturn(rt);
    QueryQuotaManager queryQuotaManager = mock(QueryQuotaManager.class);
    when(queryQuotaManager.acquire(anyString())).thenReturn(true);
    when(queryQuotaManager.acquireDatabase(anyString())).thenReturn(true);
    when(queryQuotaManager.acquireApplication(anyString())).thenReturn(true);
    CountDownLatch latch = new CountDownLatch(1);
    long[] testRequestId = {-1};
    BrokerMetrics.register(mock(BrokerMetrics.class));
    PinotConfiguration config = new PinotConfiguration();
    config.setProperty(Broker.SERVER_ADMIN_AUTH_PREFIX + ".token", serviceToken);
    config.setProperty(Broker.SERVER_ADMIN_AUTH_PREFIX + ".prefix", "Bearer");
    BrokerQueryEventListenerFactory.init(config);
    BaseSingleStageBrokerRequestHandler requestHandler =
        new BaseSingleStageBrokerRequestHandler(config, "testBrokerId", new BrokerRequestIdGenerator(), routingManager,
            new AllowAllAccessControlFactory(), queryQuotaManager, tableCache,
            ThreadAccountantUtils.getNoOpAccountant(), null) {
          @Override
          public void start() {
          }

          @Override
          public void shutDown() {
          }

          @Override
          protected BrokerResponseNative processBrokerRequest(long requestId, BrokerRequest originalBrokerRequest,
              BrokerRequest serverBrokerRequest, TableRouteInfo route, long timeoutMs, ServerStats serverStats,
              RequestContext requestContext)
              throws Exception {
            testRequestId[0] = requestId;
            latch.await();
            return BrokerResponseNative.empty();
          }
        };
    CompletableFuture<Void> queryFuture = CompletableFuture.runAsync(() -> {
      try {
        requestHandler.handleRequest(String.format("select * from %s limit 10", tableName));
      } catch (Exception e) {
        throw new RuntimeException(e);
      }
    });
    ExecutorService cancellationExecutor = Executors.newSingleThreadExecutor();
    PoolingHttpClientConnectionManager connectionManager = new PoolingHttpClientConnectionManager();
    try {
      TestUtils.waitForCondition((aVoid) -> requestHandler.getRunningServers(testRequestId[0]).size() == 1, 500, 5000,
          "Failed to submit query");
      Map.Entry<Long, String> entry = requestHandler.getRunningQueries().entrySet().iterator().next();
      Assert.assertEquals(entry.getKey().longValue(), testRequestId[0]);
      Assert.assertTrue(entry.getValue().contains("select * from myTable_OFFLINE limit 10"));
      Set<ServerInstance> servers = requestHandler.getRunningServers(testRequestId[0]);
      Assert.assertEquals(servers.size(), 1);
      Assert.assertEquals(servers.iterator().next().getHostname(), "localhost");
      Assert.assertEquals(servers.iterator().next().getPort(), 9000);
      Assert.assertEquals(servers.iterator().next().getInstanceId(), "Server_localhost_9000");
      Assert.assertEquals(servers.iterator().next().getAdminEndpoint(), "http://localhost:" + adminPort);

      Map<String, Integer> serverResponses = new HashMap<>();
      Assert.assertTrue(requestHandler.cancelQuery(testRequestId[0], 3000, cancellationExecutor, connectionManager,
          serverResponses));
      Assert.assertEquals(receivedAuthorization.get(), "Bearer " + serviceToken);
      Assert.assertEquals(serverResponses, Map.of("localhost:" + adminPort, 200));
    } finally {
      latch.countDown();
      try {
        queryFuture.get(5, TimeUnit.SECONDS);
      } finally {
        cancellationExecutor.shutdownNow();
        try {
          connectionManager.close();
        } finally {
          adminServer.stop(0);
        }
      }
    }
  }

  @Test
  public void testAddRoutingPolicyInErrMsg() {
    Assert.assertEquals(BaseSingleStageBrokerRequestHandler.addRoutingPolicyInErrMsg("error1", null, null), "error1");
    Assert.assertEquals(BaseSingleStageBrokerRequestHandler.addRoutingPolicyInErrMsg("error1", "rt_rp", null),
        "error1, with routing policy: rt_rp [realtime]");
    Assert.assertEquals(BaseSingleStageBrokerRequestHandler.addRoutingPolicyInErrMsg("error1", null, "off_rp"),
        "error1, with routing policy: off_rp [offline]");
    Assert.assertEquals(BaseSingleStageBrokerRequestHandler.addRoutingPolicyInErrMsg("error1", "rt_rp", "off_rp"),
        "error1, with routing policy: rt_rp [realtime], off_rp [offline]");
  }

  @Test
  public void testQueryHashRegisteredInMdc() {
    String queryHash = "test_hash_abc123";
    LoggerConstants.QUERY_HASH_KEY.registerInMdc(queryHash);
    String mdcValue = MDC.get(LoggerConstants.QUERY_HASH_KEY.getKey());
    Assert.assertNotNull(mdcValue, "QueryHash should be registered in MDC");
    Assert.assertEquals(mdcValue, queryHash, "MDC should contain the correct queryHash");
  }

  @Test
  public void testQueryHashNotRegisteredWhenNull() {
    String mdcValue = MDC.get(LoggerConstants.QUERY_HASH_KEY.getKey());
    Assert.assertNull(mdcValue, "Null queryHash should not be registered in MDC");
  }

  @Test
  public void testQueryHashAddedToQueryOptions() {
    String query = "SELECT * FROM myTable WHERE col = 100";
    PinotQuery pinotQuery = CalciteSqlParser.compileToPinotQuery(query);
    String queryHash = "generated_hash_xyz";
    pinotQuery.putToQueryOptions(
        CommonConstants.Broker.Request.QueryOptionKey.QUERY_HASH,
        queryHash);
    Assert.assertTrue(pinotQuery.getQueryOptions().containsKey(
        CommonConstants.Broker.Request.QueryOptionKey.QUERY_HASH),
        "QueryHash should be added to queryOptions");
    Assert.assertEquals(
        pinotQuery.getQueryOptions().get(CommonConstants.Broker.Request.QueryOptionKey.QUERY_HASH),
        queryHash,
        "QueryOptions should contain the correct queryHash value");
  }

  @Test
  public void testExtractLookupTableNames() {
    // No lookup at all
    Assert.assertEquals(extractLookupTableNames("SELECT col FROM tbl WHERE col > 1"), Set.of());

    // Select list, filter, group-by, order-by and having
    Assert.assertEquals(extractLookupTableNames("SELECT lookup('dimA', 'c', 'pk', col) FROM tbl"), Set.of("dimA"));
    Assert.assertEquals(extractLookupTableNames("SELECT col FROM tbl WHERE lookup('dimA', 'c', 'pk', col) = 'x'"),
        Set.of("dimA"));
    Assert.assertEquals(
        extractLookupTableNames("SELECT COUNT(*) FROM tbl GROUP BY lookup('dimA', 'c', 'pk', col)"), Set.of("dimA"));
    Assert.assertEquals(extractLookupTableNames("SELECT col FROM tbl ORDER BY lookup('dimA', 'c', 'pk', col)"),
        Set.of("dimA"));
    Assert.assertEquals(
        extractLookupTableNames("SELECT COUNT(*) FROM tbl GROUP BY col HAVING COUNT(*) > 1 AND MAX(col) > 0"),
        Set.of());

    // Wrapped in another function, aliased, and nested inside another lookup's join value
    Assert.assertEquals(extractLookupTableNames("SELECT UPPER(lookup('dimA', 'c', 'pk', col)) AS a FROM tbl"),
        Set.of("dimA"));
    Assert.assertEquals(
        extractLookupTableNames("SELECT lookup('dimA', 'c', 'pk', lookup('dimB', 'c', 'pk', col)) FROM tbl"),
        Set.of("dimA", "dimB"));

    // The function name is canonicalized, so casing in the query must not hide the table
    Assert.assertEquals(extractLookupTableNames("SELECT LOOKUP('dimA', 'c', 'pk', col) FROM tbl"), Set.of("dimA"));

    // Multiple distinct dimension tables
    Assert.assertEquals(extractLookupTableNames(
            "SELECT lookup('dimA', 'c', 'pk', col) FROM tbl WHERE lookup('dimB', 'c', 'pk', col) = 'x'"),
        Set.of("dimA", "dimB"));
  }

  private static final String RLS_TABLE = "myTable_OFFLINE";
  private static final String RLS_ROW_FILTER = "lotId = 'L1'";

  @Test
  public void testRowFilterAppliedToServerQueryOfPlainQuery()
      throws Exception {
    PinotQuery serverQuery = runAndCaptureServerQuery("SELECT lotId FROM " + RLS_TABLE + " LIMIT 10");
    assertHasRowFilter(serverQuery);
  }

  @Test
  public void testRowFilterAppliedToServerQueryOfGapfillQuery()
      throws Exception {
    String query = "SELECT GapFill(DATETIMECONVERT(eventTime, '1:MILLISECONDS:EPOCH', "
        + "    '1:MILLISECONDS:SIMPLE_DATE_FORMAT:yyyy-MM-dd HH:mm:ss.SSS', '1:HOURS'), "
        + "    '1:MILLISECONDS:SIMPLE_DATE_FORMAT:yyyy-MM-dd HH:mm:ss.SSS', "
        + "    '2021-11-07 4:00:00.000',  '2021-11-07 12:00:00.000', '1:HOURS',"
        + "     FILL(isOccupied, 'FILL_PREVIOUS_VALUE'), TIMESERIESON(levelId, lotId)) AS time_col,"
        + "     levelId, lotId, isOccupied "
        + "FROM " + RLS_TABLE + " "
        + "WHERE eventTime >= 1636257600000 AND eventTime <= 1636286400000 "
        + "LIMIT 200 ";
    assertHasRowFilter(runAndCaptureServerQuery(query));
  }

  @Test
  public void testRowFilterAppliedToServerQueryOfGapfillSubquery()
      throws Exception {
    String query = "SELECT time_col, levelId, lotId, isOccupied FROM ("
        + "  SELECT GapFill(DATETIMECONVERT(eventTime, '1:MILLISECONDS:EPOCH', "
        + "    '1:MILLISECONDS:SIMPLE_DATE_FORMAT:yyyy-MM-dd HH:mm:ss.SSS', '1:HOURS'), "
        + "    '1:MILLISECONDS:SIMPLE_DATE_FORMAT:yyyy-MM-dd HH:mm:ss.SSS', "
        + "    '2021-11-07 4:00:00.000',  '2021-11-07 12:00:00.000', '1:HOURS',"
        + "     FILL(isOccupied, 'FILL_PREVIOUS_VALUE'), TIMESERIESON(levelId, lotId)) AS time_col,"
        + "     isOccupied, lotId, levelId"
        + "  FROM " + RLS_TABLE + " "
        + "  WHERE eventTime >= 1636257600000 AND eventTime <= 1636286400000 "
        + "  LIMIT 200 "
        + ") WHERE isOccupied = 1 LIMIT 200";
    assertHasRowFilter(runAndCaptureServerQuery(query));
  }

  @Test
  public void testRowFilterAppliedWithExpressionOverride()
      throws Exception {
    // The table rewrites UPPER(levelId) to the derived column levelIdUpper. The override is applied to the query sent
    // to the servers after the row filter is added to its filter.
    Map<Expression, Expression> expressionOverrides = Map.of(CalciteSqlParser.compileToExpression("UPPER(levelId)"),
        RequestUtils.getIdentifierExpression("levelIdUpper"));
    PinotQuery serverQuery = runAndCaptureServerQuery(
        "SELECT lotId FROM " + RLS_TABLE + " WHERE UPPER(levelId) = 'A' LIMIT 10", expressionOverrides);
    assertHasRowFilter(serverQuery);
    String filter = serverQuery.getFilterExpression().toString();
    Assert.assertTrue(filter.contains("levelIdUpper"), "The expression override was not applied: " + filter);

    // A query without a filter of its own: the filter sent to the servers is the row filter alone
    assertHasRowFilter(runAndCaptureServerQuery("SELECT lotId FROM " + RLS_TABLE + " LIMIT 10", expressionOverrides));
  }

  @Test
  public void testApplyRowFiltersToServerQueryRefusesOtherTable() {
    PinotQuery serverQuery = CalciteSqlParser.compileToPinotQuery("SELECT lotId FROM otherTable");
    Assert.assertThrows(IllegalStateException.class,
        () -> BaseSingleStageBrokerRequestHandler.applyRowFiltersToServerQuery(serverQuery, "myTable",
            "rlsFilters-myTable", RLS_ROW_FILTER));
    Assert.assertNull(serverQuery.getFilterExpression());
  }

  private static void assertHasRowFilter(PinotQuery serverQuery) {
    Assert.assertNotNull(serverQuery, "The query was not sent to the servers");
    Expression filter = serverQuery.getFilterExpression();
    Assert.assertNotNull(filter, "The query sent to the servers has no filter");
    String rowFilter = CalciteSqlParser.compileToExpression(RLS_ROW_FILTER).toString();
    Assert.assertTrue(filter.toString().contains(rowFilter),
        "The query sent to the servers does not carry the row filter: " + filter);
  }

  @Test
  public void testLogicalTableQueryRefusedForRowFilteredPrincipal()
      throws Exception {
    // A row filter on one physical table of the logical table refuses the query
    WebApplicationException e = Assert.expectThrows(WebApplicationException.class,
        () -> runLogicalTableQuery("physB_OFFLINE"::equals));
    Assert.assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());
    Assert.assertTrue(e.getMessage().contains("physB_OFFLINE"), e.getMessage());
    Assert.assertTrue(e.getMessage().contains("logical table " + LOGICAL_TABLE), e.getMessage());

    // So does a row filter on the logical table itself
    Assert.expectThrows(WebApplicationException.class, () -> runLogicalTableQuery(LOGICAL_TABLE::equals));

    // A principal without row filters is not refused for row filters (the mocked quota then rejects the query)
    BrokerResponse response = runLogicalTableQuery(table -> false);
    Assert.assertEquals(response.getExceptions().get(0).getErrorCode(),
        QueryErrorCode.TOO_MANY_REQUESTS.getId());
  }

  @Test
  public void testLogicalTableRefusalIsAudited()
      throws Exception {
    // The tables were authorized, so the refusal is audited as a denial on the table whose row filters caused it
    List<String> audited = new CopyOnWriteArrayList<>();
    Assert.expectThrows(WebApplicationException.class,
        () -> runLogicalTableQuery("physB_OFFLINE"::equals, audited::add));
    Assert.assertEquals(audited, List.of("physB_OFFLINE LogicalTableQuery: row filters apply to table physB_OFFLINE, "
        + "which a query of logical table " + LOGICAL_TABLE + " cannot apply"));

    audited.clear();
    runLogicalTableQuery(table -> false, audited::add);
    Assert.assertEquals(audited, List.of(), "no refusal, nothing audited");

    // An audit failure does not turn the refusal into an allow
    WebApplicationException e = Assert.expectThrows(WebApplicationException.class,
        () -> runLogicalTableQuery("physB_OFFLINE"::equals, audit -> {
          throw new IllegalStateException("audit failed");
        }));
    Assert.assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());
  }

  @Test
  public void testLookupTableRefusalIsAudited()
      throws Exception {
    List<String> audited = new CopyOnWriteArrayList<>();
    BaseSingleStageBrokerRequestHandler requestHandler =
        newRowFilteredRequestHandler(mock(TableCache.class), mock(QueryQuotaManager.class), new AtomicReference<>(),
            RLS_TABLE, "dimTable"::equals, audited::add);
    WebApplicationException e = Assert.expectThrows(WebApplicationException.class, () -> requestHandler.handleRequest(
        "SELECT lookup('dimTable', 'name', 'id', lotId) FROM " + RLS_TABLE + " LIMIT 10"));
    Assert.assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());
    Assert.assertEquals(audited, List.of("dimTable LookupTableQuery: row filters apply to dimension table dimTable, "
        + "which lookup() in a query of " + RLS_TABLE + " cannot apply"));
  }

  private static final String LOGICAL_TABLE = "logicalTable";

  private static BrokerResponse runLogicalTableQuery(Predicate<String> filteredTables)
      throws Exception {
    return runLogicalTableQuery(filteredTables, audit -> {
    });
  }

  private static BrokerResponse runLogicalTableQuery(Predicate<String> filteredTables, Consumer<String> audit)
      throws Exception {
    TableCache tableCache = mock(TableCache.class);
    LogicalTableConfig logicalTableConfig = new LogicalTableConfig();
    logicalTableConfig.setTableName(LOGICAL_TABLE);
    logicalTableConfig.setPhysicalTableConfigMap(
        Map.of("physA_OFFLINE", new PhysicalTableConfig(), "physB_OFFLINE", new PhysicalTableConfig()));
    when(tableCache.getLogicalTableConfig(LOGICAL_TABLE)).thenReturn(logicalTableConfig);
    BaseSingleStageBrokerRequestHandler requestHandler =
        newRowFilteredRequestHandler(tableCache, mock(QueryQuotaManager.class), new AtomicReference<>(),
            LOGICAL_TABLE, filteredTables, audit);
    return requestHandler.handleRequest("SELECT lotId FROM " + LOGICAL_TABLE + " LIMIT 10");
  }

  /// Access control that allows every table and returns {@link #RLS_ROW_FILTER} as the row filter of the tables
  /// accepted by `filteredTables`; queries it is told were refused go to `audit` as `<table> <action>: <reason>`
  private static AccessControlFactory rowFilteredAccessControlFactory(Predicate<String> filteredTables,
      Consumer<String> audit) {
    AccessControl accessControl = new AccessControl() {
      @Override
      public AuthorizationResult authorize(RequesterIdentity requesterIdentity, BrokerRequest brokerRequest) {
        return BasicAuthorizationResultImpl.success();
      }

      @Override
      public TableAuthorizationResult authorize(RequesterIdentity requesterIdentity, Set<String> tables) {
        return TableAuthorizationResult.success();
      }

      @Override
      public TableRowColAccessResult getRowColFilters(RequesterIdentity requesterIdentity, String table) {
        return filteredTables.test(table) ? new TableRowColAccessResultImpl(List.of(RLS_ROW_FILTER))
            : TableRowColAccessResultImpl.unrestricted();
      }

      @Override
      public void auditDenied(RequesterIdentity requesterIdentity, String table, String action, String reason) {
        audit.accept(table + " " + action + ": " + reason);
      }
    };
    return new AccessControlFactory() {
      @Override
      public AccessControl create() {
        return accessControl;
      }
    };
  }

  private static BaseSingleStageBrokerRequestHandler newRowFilteredRequestHandler(TableCache tableCache,
      QueryQuotaManager queryQuotaManager, AtomicReference<BrokerRequest> serverRequest, String queriedTable,
      Predicate<String> filteredTables) {
    return newRowFilteredRequestHandler(tableCache, queryQuotaManager, serverRequest, queriedTable, filteredTables,
        audit -> {
        });
  }

  private static BaseSingleStageBrokerRequestHandler newRowFilteredRequestHandler(TableCache tableCache,
      QueryQuotaManager queryQuotaManager, AtomicReference<BrokerRequest> serverRequest, String queriedTable,
      Predicate<String> filteredTables, Consumer<String> audit) {
    TableConfig tableCfg = mock(TableConfig.class);
    when(tableCache.getActualTableName(anyString())).thenReturn(queriedTable);
    // No column name map: column names are taken as written, without a schema
    when(tableCache.getColumnNameMap(anyString())).thenReturn(null);
    when(tableCache.getExpressionOverrideMap(anyString())).thenReturn(null);
    when(tableCfg.getTenantConfig()).thenReturn(new TenantConfig("tier_BROKER", "tier_SERVER", null));
    when(tableCache.getTableConfig(RLS_TABLE)).thenReturn(tableCfg);
    BrokerRoutingManager routingManager = mock(BrokerRoutingManager.class);
    when(routingManager.routingExists(RLS_TABLE)).thenReturn(true);
    when(routingManager.getQueryTimeoutMs(RLS_TABLE)).thenReturn(10000L);
    RoutingTable rt = mock(RoutingTable.class);
    InstanceConfig serverConfig = new InstanceConfig("Server_localhost_9000");
    serverConfig.setHostName("localhost");
    serverConfig.setPort("9000");
    when(rt.getServerInstanceToSegmentsMap()).thenReturn(Map.of(new ServerInstance(serverConfig),
        new SegmentsToQuery(List.of("segment01"), List.of())));
    when(routingManager.getRoutingTable(any(), Mockito.anyLong())).thenReturn(rt);
    when(queryQuotaManager.acquire(anyString())).thenReturn(true);
    when(queryQuotaManager.acquireDatabase(anyString())).thenReturn(true);
    when(queryQuotaManager.acquireApplication(anyString())).thenReturn(true);
    BrokerMetrics.register(mock(BrokerMetrics.class));
    PinotConfiguration config = new PinotConfiguration();
    config.setProperty(Broker.CONFIG_OF_BROKER_ENABLE_ROW_COLUMN_LEVEL_AUTH, true);
    BrokerQueryEventListenerFactory.init(config);
    return new BaseSingleStageBrokerRequestHandler(config, "testBrokerId", new BrokerRequestIdGenerator(),
        routingManager, rowFilteredAccessControlFactory(filteredTables, audit), queryQuotaManager, tableCache,
        ThreadAccountantUtils.getNoOpAccountant(), null) {
      @Override
      public void start() {
      }

      @Override
      public void shutDown() {
      }

      @Override
      protected BrokerResponseNative processBrokerRequest(long requestId, BrokerRequest originalBrokerRequest,
          BrokerRequest serverBrokerRequest, TableRouteInfo route, long timeoutMs, ServerStats serverStats,
          RequestContext requestContext) {
        BrokerRequest sent = route.getOfflineBrokerRequest() != null ? route.getOfflineBrokerRequest()
            : serverBrokerRequest;
        serverRequest.set(sent);
        return BrokerResponseNative.empty();
      }
    };
  }

  /// Runs the query as a row-filtered principal and returns the query that would be sent to the servers
  private static PinotQuery runAndCaptureServerQuery(String query)
      throws Exception {
    return runAndCaptureServerQuery(query, null);
  }

  /// Same as {@link #runAndCaptureServerQuery(String)}, for a table with the given expression overrides
  private static PinotQuery runAndCaptureServerQuery(String query,
      @Nullable Map<Expression, Expression> expressionOverrides)
      throws Exception {
    AtomicReference<BrokerRequest> serverRequest = new AtomicReference<>();
    TableCache tableCache = mock(TableCache.class);
    BaseSingleStageBrokerRequestHandler requestHandler =
        newRowFilteredRequestHandler(tableCache, mock(QueryQuotaManager.class), serverRequest, RLS_TABLE,
            table -> true);
    when(tableCache.getExpressionOverrideMap(anyString())).thenReturn(expressionOverrides);
    BrokerResponse response = requestHandler.handleRequest(query);
    BrokerRequest sent = serverRequest.get();
    Assert.assertNotNull(sent, "The query was not sent to the servers: " + response.toJsonString());
    return sent.getPinotQuery();
  }

  private static Set<String> extractLookupTableNames(String sql) {
    return BaseSingleStageBrokerRequestHandler.extractLookupTableNames(CalciteSqlParser.compileToPinotQuery(sql));
  }
}
