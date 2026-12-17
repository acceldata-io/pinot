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
package org.apache.pinot.core.transport.grpc;

import io.grpc.Status;
import io.grpc.StatusException;
import io.grpc.stub.StreamObserver;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.apache.commons.io.FileUtils;
import org.apache.pinot.common.config.GrpcConfig;
import org.apache.pinot.common.datatable.DataTable;
import org.apache.pinot.common.datatable.DataTableFactory;
import org.apache.pinot.common.proto.Server.ServerRequest;
import org.apache.pinot.common.proto.Server.ServerResponse;
import org.apache.pinot.common.proto.Server.TableSegmentsInfo;
import org.apache.pinot.common.request.Expression;
import org.apache.pinot.common.request.PinotQuery;
import org.apache.pinot.common.utils.request.RequestUtils;
import org.apache.pinot.core.auth.authz.TestAuth;
import org.apache.pinot.core.plan.maker.InstancePlanMakerImplV2;
import org.apache.pinot.core.query.executor.QueryExecutor;
import org.apache.pinot.core.query.request.ServerQueryRequest;
import org.apache.pinot.core.query.request.context.QueryContext;
import org.apache.pinot.segment.local.indexsegment.immutable.ImmutableSegmentLoader;
import org.apache.pinot.segment.local.segment.creator.impl.SegmentIndexCreationDriverImpl;
import org.apache.pinot.segment.local.segment.readers.GenericRowRecordReader;
import org.apache.pinot.segment.spi.ImmutableSegment;
import org.apache.pinot.segment.spi.SegmentContext;
import org.apache.pinot.segment.spi.creator.SegmentGeneratorConfig;
import org.apache.pinot.server.access.AccessControl;
import org.apache.pinot.server.access.GrpcRequesterIdentity;
import org.apache.pinot.server.access.PinotAuthAccessFactory;
import org.apache.pinot.spi.accounting.ThreadAccountantUtils;
import org.apache.pinot.spi.config.table.TableConfig;
import org.apache.pinot.spi.config.table.TableType;
import org.apache.pinot.spi.data.FieldSpec.DataType;
import org.apache.pinot.spi.data.Schema;
import org.apache.pinot.spi.data.readers.GenericRow;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.utils.CommonConstants.Query.Request;
import org.apache.pinot.spi.utils.CommonConstants.Server;
import org.apache.pinot.spi.utils.ReadMode;
import org.apache.pinot.spi.utils.builder.TableConfigBuilder;
import org.apache.pinot.sql.parsers.CalciteSqlParser;
import org.apache.pinot.sql.parsers.rewriter.RlsUtils;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.assertTrue;


/// A query sent straight to a server over gRPC (as the Spark connector does) is restricted to the requester's row
/// filters on the table; a row filter that cannot be applied refuses the query. Segment data access stays refused to
/// row-filtered requesters.
public class GrpcQueryServerRowFilterTest {
  private static final File INDEX_DIR = new File(FileUtils.getTempDirectory(), "GrpcQueryServerRowFilterTest");
  private static final String RAW_TABLE_NAME = "orders";
  private static final String SEGMENT_NAME = "orders_0";

  private ImmutableSegment _segment;
  private ExecutorService _executorService;
  private GrpcQueryServer _server;
  private AccessControl _accessControl;

  @BeforeClass
  public void setUp()
      throws Exception {
    FileUtils.deleteQuietly(INDEX_DIR);
    Schema schema = new Schema.SchemaBuilder().setSchemaName(RAW_TABLE_NAME)
        .addSingleValueDimension("id", DataType.INT)
        .addSingleValueDimension("region", DataType.STRING)
        .build();
    TableConfig tableConfig = new TableConfigBuilder(TableType.OFFLINE).setTableName(RAW_TABLE_NAME).build();
    List<GenericRow> rows = new ArrayList<>();
    String[] regions = {"north", "south", "east"};
    for (int i = 0; i < 9; i++) {
      GenericRow row = new GenericRow();
      row.putValue("id", i);
      row.putValue("region", regions[i % 3]);
      rows.add(row);
    }
    SegmentGeneratorConfig segmentGeneratorConfig = new SegmentGeneratorConfig(tableConfig, schema);
    segmentGeneratorConfig.setTableName(RAW_TABLE_NAME);
    segmentGeneratorConfig.setSegmentName(SEGMENT_NAME);
    segmentGeneratorConfig.setOutDir(INDEX_DIR.getPath());
    SegmentIndexCreationDriverImpl driver = new SegmentIndexCreationDriverImpl();
    driver.init(segmentGeneratorConfig, new GenericRowRecordReader(rows));
    driver.build();
    _segment = ImmutableSegmentLoader.load(new File(INDEX_DIR, SEGMENT_NAME), ReadMode.mmap);

    // The native authorizer: alice reads orders and the dimension table dimfiltered restricted to the south region,
    // payments with a filter that does not parse, customers and the dimension table dim without filters, and no other
    // table (e.g. secret); bob reads everything; svc-pinot is a service account
    Map<String, Object> settings = TestAuth.settings();
    settings.remove("pinot.authz.native.authorizer.class");
    settings.put("pinot.authz.mode", "native");
    settings.put("pinot.authz.service.accounts", "svc-pinot");
    settings.put("pinot.authz.native.rules", "filtered,all");
    settings.put("pinot.authz.native.rule.filtered.users", "alice,svc-pinot");
    settings.put("pinot.authz.native.rule.filtered.permissions", "READ");
    settings.put("pinot.authz.native.rule.filtered.tables", "orders,payments,customers,dim,dimfiltered");
    settings.put("pinot.authz.native.rule.filtered.rowFilter.orders", "region = 'south'");
    settings.put("pinot.authz.native.rule.filtered.rowFilter.payments", "region = = 'south'");
    settings.put("pinot.authz.native.rule.filtered.rowFilter.dimfiltered", "region = 'south'");
    settings.put("pinot.authz.native.rule.all.users", "bob");
    settings.put("pinot.authz.native.rule.all.permissions", "READ");
    settings.put("pinot.authz.native.rule.all.tables", "*");
    PinotAuthAccessFactory factory = new PinotAuthAccessFactory();
    factory.init(new PinotConfiguration(settings));
    _accessControl = factory.create();

    // Executes the query the server would run on the segment
    _executorService = Executors.newFixedThreadPool(2);
    QueryExecutor queryExecutor = mock(QueryExecutor.class);
    when(queryExecutor.execute(any(), any(), any())).thenAnswer(invocation -> {
      ServerQueryRequest queryRequest = invocation.getArgument(0);
      QueryContext queryContext = queryRequest.getQueryContext();
      queryContext.setEndTimeMs(System.currentTimeMillis() + Server.DEFAULT_QUERY_EXECUTOR_TIMEOUT_MS);
      return new InstancePlanMakerImplV2().makeInstancePlan(List.of(new SegmentContext(_segment)), queryContext,
          _executorService).execute();
    });
    _server = new GrpcQueryServer("Server_localhost_0", 0, new GrpcConfig(Map.of()), null, queryExecutor,
        _accessControl, ThreadAccountantUtils.getNoOpAccountant());
  }

  @AfterClass
  public void tearDown() {
    _segment.destroy();
    _executorService.shutdownNow();
    FileUtils.deleteQuietly(INDEX_DIR);
  }

  @Test
  public void testRowFilteredQueryReturnsOnlyPermittedRows()
      throws Exception {
    assertEquals(regions(submit("alice", "SELECT id, region FROM orders_OFFLINE LIMIT 100")), List.of("south"));
    // The row filter is required in addition to the query's own filter
    DataTable dataTable = submit("alice", "SELECT id, region FROM orders_OFFLINE WHERE id > 4 LIMIT 100");
    assertEquals(regions(dataTable), List.of("south"));
    assertEquals(dataTable.getNumberOfRows(), 1);
    // A query option naming the row filter key does not replace the principal's row filter
    String withOption = "SET \"" + RlsUtils.buildRlsFilterKey(RAW_TABLE_NAME) + "\" = 'id >= 0'; "
        + "SELECT id, region FROM orders_OFFLINE LIMIT 100";
    assertEquals(regions(submit("alice", withOption)), List.of("south"));
  }

  @Test
  public void testUnfilteredRequestersReadAllRows()
      throws Exception {
    List<String> all = List.of("east", "north", "south");
    assertEquals(regions(submit("bob", "SELECT id, region FROM orders_OFFLINE LIMIT 100")), all);
    assertEquals(regions(submit("svc-pinot", "SELECT id, region FROM orders_OFFLINE LIMIT 100")), all,
        "service accounts are not filtered");
    assertEquals(regions(submit("alice", "SELECT id, region FROM customers_OFFLINE LIMIT 100")), all,
        "no row filter on that table");
  }

  @Test
  public void testRowFilterThatCannotBeAppliedRefusesTheQuery() {
    StatusException e = expectRefused(() -> submit("alice", "SELECT id, region FROM payments_OFFLINE LIMIT 100"));
    assertEquals(e.getStatus().getCode(), Status.Code.PERMISSION_DENIED);
    assertFalse(e.getStatus().getDescription().contains("= ="), "the row filter is not shown to the client");
    // An unauthorized requester is refused as before
    assertEquals(expectRefused(() -> submit("carol", "SELECT id FROM orders_OFFLINE LIMIT 1")).getStatus().getCode(),
        Status.Code.NOT_FOUND);
  }

  @Test
  public void testRowFiltersAreNotAppliedToQueriesTheyCannotRestrict() {
    String sql = "SELECT id FROM orders_OFFLINE LIMIT 10";
    List<String> rowFilters = List.of("region = 'south'");

    // Expression override hints could rewrite the expressions of the row filter on the segments
    PinotQuery withHints = CalciteSqlParser.compileToPinotQuery(sql);
    Expression region = RequestUtils.getIdentifierExpression("region");
    withHints.putToExpressionOverrideHints(region, RequestUtils.getIdentifierExpression("id"));
    assertThrows(IllegalStateException.class,
        () -> GrpcQueryServer.applyRowFilters(ServerRequest.getDefaultInstance(), withHints, rowFilters));
    assertEquals(withHints.getFilterExpression(), null);

    // Segments of several tables (a logical table)
    ServerRequest severalTables = ServerRequest.newBuilder()
        .addTableSegmentsInfo(TableSegmentsInfo.newBuilder()
            .setTableName("other_OFFLINE").addSegments("other_0"))
        .build();
    assertThrows(IllegalStateException.class,
        () -> GrpcQueryServer.applyRowFilters(severalTables, CalciteSqlParser.compileToPinotQuery(sql), rowFilters));

    // A query the filters can be applied to
    PinotQuery query = CalciteSqlParser.compileToPinotQuery(sql);
    GrpcQueryServer.applyRowFilters(ServerRequest.getDefaultInstance(), query, rowFilters);
    assertNotNull(query.getFilterExpression());
  }

  @Test
  public void testEveryTableTheQueryReadsIsAuthorized()
      throws Exception {
    // A LOOKUP of a dimension table the requester may not read
    String lookupSecret = "SELECT id, LOOKUP('secret', 'region', 'id', id) FROM customers_OFFLINE LIMIT 10";
    assertEquals(expectRefused(() -> submit("alice", lookupSecret)).getStatus().getCode(), Status.Code.NOT_FOUND);
    // Also nested in another function
    String nested = "SELECT id FROM customers_OFFLINE WHERE UPPER(LOOKUP('secret', 'region', 'id', id)) = 'A' LIMIT 10";
    assertEquals(expectRefused(() -> submit("alice", nested)).getStatus().getCode(), Status.Code.NOT_FOUND);
    // A LOOKUP of a dimension table with row filters for the requester: LOOKUP cannot apply them
    String lookupFiltered = "SELECT id, LOOKUP('dimfiltered', 'region', 'id', id) FROM customers_OFFLINE LIMIT 10";
    StatusException e = expectRefused(() -> submit("alice", lookupFiltered));
    assertEquals(e.getStatus().getCode(), Status.Code.PERMISSION_DENIED);
    assertFalse(e.getStatus().getDescription().contains("south"), "the row filter is not shown to the client");
    // Segments of a table the requester may not read, or that has row filters for the requester
    String plain = "SELECT id FROM customers_OFFLINE LIMIT 10";
    assertEquals(expectRefused(() -> submit("alice", plain, "secret_OFFLINE")).getStatus().getCode(),
        Status.Code.NOT_FOUND);
    assertEquals(expectRefused(() -> submit("alice", plain, "dimfiltered_OFFLINE")).getStatus().getCode(),
        Status.Code.PERMISSION_DENIED);
    // Readable segment tables are allowed
    assertEquals(regions(submit("alice", "SELECT id, region FROM customers_OFFLINE LIMIT 100", "dim_OFFLINE")),
        List.of("east", "north", "south"));
  }

  @Test
  public void testOtherTablesOfAllowedRequesters() {
    PinotQuery lookups = CalciteSqlParser.compileToPinotQuery(
        "SELECT LOOKUP('dim', 'region', 'id', id), LOOKUP('dimfiltered', 'region', 'id', id) FROM orders LIMIT 1");
    ServerRequest withSegments = ServerRequest.newBuilder()
        .addTableSegmentsInfo(TableSegmentsInfo.newBuilder().setTableName("secret_OFFLINE").addSegments("s"))
        .build();
    for (String user : List.of("bob", "svc-pinot")) {
      assertNull(_server.authorizeOtherTables(identity(user), withSegments, lookups), user);
    }
    // A readable dimension table without row filters
    PinotQuery lookupDim = CalciteSqlParser.compileToPinotQuery(
        "SELECT LOOKUP('dim', 'region', 'id', id) FROM customers LIMIT 1");
    assertNull(_server.authorizeOtherTables(identity("alice"), ServerRequest.getDefaultInstance(), lookupDim));
  }

  @Test
  public void testLookupTableNames() {
    PinotQuery query = CalciteSqlParser.compileToPinotQuery("SELECT LOOKUP('a', 'x', 'id', LOOKUP('b', 'id', 'k', k)), "
        + "COUNT(*) FROM t WHERE LOOKUP('c', 'x', 'id', id) = 1 "
        + "GROUP BY LOOKUP('a', 'x', 'id', LOOKUP('b', 'id', 'k', k))"
        + " HAVING MAX(LOOKUP('d', 'x', 'id', id)) > 1 ORDER BY MIN(LOOKUP('f', 'x', 'id', id)) LIMIT 1");
    assertEquals(GrpcQueryServer.getLookupTableNames(query), Set.of("a", "b", "c", "d", "f"));

    // In expression override hints (a crafted broker request) and in any spelling of the function name
    PinotQuery withHints = CalciteSqlParser.compileToPinotQuery("SELECT id FROM t LIMIT 1");
    Expression lookup = RequestUtils.getFunctionExpression("LOOK_UP", RequestUtils.getLiteralExpression("e"),
        RequestUtils.getLiteralExpression("x"), RequestUtils.getLiteralExpression("id"),
        RequestUtils.getIdentifierExpression("id"));
    withHints.putToExpressionOverrideHints(RequestUtils.getIdentifierExpression("id"), lookup);
    assertEquals(GrpcQueryServer.getLookupTableNames(withHints), Set.of("e"));

    // A table that is not a string literal cannot be authorized
    PinotQuery notLiteral = CalciteSqlParser.compileToPinotQuery("SELECT LOOKUP(name, 'x', 'id', id) FROM t LIMIT 1");
    assertThrows(IllegalArgumentException.class, () -> GrpcQueryServer.getLookupTableNames(notLiteral));
  }

  @Test
  public void testSegmentDataAccessStaysRefusedToRowFilteredRequesters() {
    assertFalse(_accessControl.hasDataAccess(identity("alice"), "orders_OFFLINE"));
    assertTrue(_accessControl.hasDataAccess(identity("bob"), "orders_OFFLINE"));
    assertTrue(_accessControl.hasDataAccess(identity("svc-pinot"), "orders_OFFLINE"));
  }

  private static GrpcRequesterIdentity identity(String user) {
    return new GrpcRequesterIdentity(Map.of("authorization", "Bearer " + user));
  }

  /// Submits the query as the given user, with segments of the given other tables, and returns the data the server
  /// sends back
  private DataTable submit(String user, String sql, String... segmentTables)
      throws Exception {
    ServerRequest.Builder requestBuilder = ServerRequest.newBuilder()
        .putMetadata(Request.MetadataKeys.REQUEST_ID, "1")
        .putMetadata(Request.MetadataKeys.PAYLOAD_TYPE, Request.PayloadType.SQL)
        .putMetadata("authorization", "Bearer " + user)
        .setSql(sql)
        .addSegments(SEGMENT_NAME);
    for (String segmentTable : segmentTables) {
      requestBuilder.addTableSegmentsInfo(
          TableSegmentsInfo.newBuilder().setTableName(segmentTable).addSegments(SEGMENT_NAME));
    }
    ServerRequest request = requestBuilder.build();
    RecordingObserver observer = new RecordingObserver();
    _server.submit(request, observer);
    if (observer._error != null) {
      throw observer._error;
    }
    assertTrue(observer._completed);
    assertEquals(observer._responses.size(), 1);
    return DataTableFactory.getDataTable(observer._responses.get(0).getPayload().asReadOnlyByteBuffer());
  }

  private static StatusException expectRefused(ThrowingRunnable runnable) {
    try {
      runnable.run();
    } catch (StatusException e) {
      return e;
    } catch (Exception e) {
      throw new AssertionError("Unexpected failure", e);
    }
    throw new AssertionError("The query was not refused");
  }

  /// The distinct regions of the returned rows, sorted
  private static List<String> regions(DataTable dataTable) {
    int regionColumn = dataTable.getDataSchema().getColumnNames()[0].equals("region") ? 0 : 1;
    TreeSet<String> regions = new TreeSet<>();
    for (int row = 0; row < dataTable.getNumberOfRows(); row++) {
      regions.add(dataTable.getString(row, regionColumn));
    }
    return new ArrayList<>(regions);
  }

  private interface ThrowingRunnable {
    void run()
        throws Exception;
  }

  private static final class RecordingObserver implements StreamObserver<ServerResponse> {
    final List<ServerResponse> _responses = new ArrayList<>();
    Exception _error;
    boolean _completed;

    @Override
    public void onNext(ServerResponse response) {
      _responses.add(response);
    }

    @Override
    public void onError(Throwable t) {
      _error = t instanceof Exception ? (Exception) t : new RuntimeException(t);
    }

    @Override
    public void onCompleted() {
      _completed = true;
    }
  }
}
