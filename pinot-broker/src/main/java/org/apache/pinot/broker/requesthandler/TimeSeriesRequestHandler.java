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

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.annotations.VisibleForTesting;
import com.google.common.base.Preconditions;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Stack;
import java.util.TreeSet;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import javax.annotation.Nullable;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.core.HttpHeaders;
import javax.ws.rs.core.Response;
import org.apache.commons.lang3.StringUtils;
import org.apache.hc.client5.http.io.HttpClientConnectionManager;
import org.apache.http.client.utils.URLEncodedUtils;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.broker.AccessControlFactory;
import org.apache.pinot.broker.queryquota.QueryQuotaManager;
import org.apache.pinot.broker.routing.manager.BrokerRoutingManager;
import org.apache.pinot.common.config.provider.TableCache;
import org.apache.pinot.common.datatable.DataTable;
import org.apache.pinot.common.metrics.BrokerMeter;
import org.apache.pinot.common.metrics.BrokerTimer;
import org.apache.pinot.common.request.context.ExpressionContext;
import org.apache.pinot.common.request.context.FilterContext;
import org.apache.pinot.common.request.context.RequestContextUtils;
import org.apache.pinot.common.response.BrokerResponse;
import org.apache.pinot.common.response.broker.BrokerResponseNative;
import org.apache.pinot.common.response.broker.ResultTable;
import org.apache.pinot.common.response.mapper.TimeSeriesResponseMapper;
import org.apache.pinot.common.utils.DataSchema;
import org.apache.pinot.common.utils.HumanReadableDuration;
import org.apache.pinot.core.auth.Actions;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.core.auth.authz.AccessEnforcer;
import org.apache.pinot.core.routing.MultiClusterRoutingContext;
import org.apache.pinot.query.service.dispatch.timeseries.TimeSeriesQueryDispatcher;
import org.apache.pinot.spi.accounting.ThreadAccountant;
import org.apache.pinot.spi.auth.AuthorizationResult;
import org.apache.pinot.spi.auth.broker.RequesterIdentity;
import org.apache.pinot.spi.data.Schema;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.exception.QueryErrorCode;
import org.apache.pinot.spi.exception.QueryException;
import org.apache.pinot.spi.trace.DefaultRequestContext;
import org.apache.pinot.spi.trace.RequestContext;
import org.apache.pinot.spi.utils.JsonUtils;
import org.apache.pinot.spi.utils.builder.TableNameBuilder;
import org.apache.pinot.sql.parsers.CalciteSqlParser;
import org.apache.pinot.sql.parsers.SqlNodeAndOptions;
import org.apache.pinot.tsdb.planner.TimeSeriesQueryEnvironment;
import org.apache.pinot.tsdb.planner.physical.TimeSeriesDispatchablePlan;
import org.apache.pinot.tsdb.spi.RangeTimeSeriesRequest;
import org.apache.pinot.tsdb.spi.TimeSeriesLogicalPlanResult;
import org.apache.pinot.tsdb.spi.plan.BaseTimeSeriesPlanNode;
import org.apache.pinot.tsdb.spi.plan.LeafTimeSeriesPlanNode;
import org.apache.pinot.tsdb.spi.series.TimeSeriesBlock;
import org.apache.pinot.tsdb.spi.series.TimeSeriesBuilderFactoryProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public class TimeSeriesRequestHandler extends BaseBrokerRequestHandler {
  private static final Logger LOGGER = LoggerFactory.getLogger(TimeSeriesRequestHandler.class);
  private static final long DEFAULT_STEP_SECONDS = 60L;

  private final TimeSeriesQueryEnvironment _queryEnvironment;
  private final TimeSeriesQueryDispatcher _queryDispatcher;

  public TimeSeriesRequestHandler(PinotConfiguration config, String brokerId,
      BrokerRequestIdGenerator requestIdGenerator, BrokerRoutingManager routingManager,
      AccessControlFactory accessControlFactory, QueryQuotaManager queryQuotaManager, TableCache tableCache,
      ThreadAccountant threadAccountant,
      MultiClusterRoutingContext multiClusterRoutingContext) {
    super(config, brokerId, requestIdGenerator, routingManager, accessControlFactory, queryQuotaManager, tableCache,
        threadAccountant, multiClusterRoutingContext);
    TimeSeriesBuilderFactoryProvider.init(config);
    _queryEnvironment = new TimeSeriesQueryEnvironment(config, routingManager, tableCache);
    _queryEnvironment.init(config);
    _queryDispatcher = new TimeSeriesQueryDispatcher();
  }

  @Override
  protected BrokerResponse handleRequest(long requestId, String query, @Nullable SqlNodeAndOptions sqlNodeAndOptions,
      JsonNode request, @Nullable RequesterIdentity requesterIdentity, RequestContext requestContext,
      @Nullable HttpHeaders httpHeaders, AccessControl accessControl)
      throws Exception {
    throw new IllegalArgumentException("Not supported yet");
  }

  @Override
  protected boolean handleCancel(long queryId, int timeoutMs, Executor executor, HttpClientConnectionManager connMgr,
      Map<String, Integer> serverResponses)
      throws Exception {
    throw new IllegalArgumentException("Not supported yet");
  }

  @Override
  public void start() {
    LOGGER.info("Starting time-series request handler");
    _queryDispatcher.start();
  }

  @Override
  public void shutDown() {
    LOGGER.info("Shutting down time-series request handler");
    _queryDispatcher.shutdown();
  }

  // TODO: Consider returning BrokerResponse instead of TimeSeriesBlock for consistency with other handlers.
  @Override
  public TimeSeriesBlock handleTimeSeriesRequest(String lang, String rawQueryParamString,
      Map<String, String> queryParams, RequestContext requestContext, RequesterIdentity requesterIdentity,
      HttpHeaders httpHeaders) throws QueryException {
    TimeSeriesBlock timeSeriesBlock = null;
    long queryStartTime = System.currentTimeMillis();
    try {
      _brokerMetrics.addMeteredGlobalValue(BrokerMeter.TIME_SERIES_GLOBAL_QUERIES, 1);
      requestContext.setBrokerId(_brokerId);
      requestContext.setRequestId(_requestIdGenerator.get());
      setTrackedHeadersInRequestContext(requestContext, httpHeaders, _trackedHeaders);

      firstStageAccessControlCheck(requesterIdentity);
      RangeTimeSeriesRequest timeSeriesRequest;
      try {
        timeSeriesRequest = buildRangeTimeSeriesRequest(lang, rawQueryParamString, queryParams);
      } catch (URISyntaxException e) {
        throw new QueryException(QueryErrorCode.TIMESERIES_PARSING, "Error building RangeTimeSeriesRequest: "
            + e.getMessage(), e);
      }
      requestContext.setQuery(timeSeriesRequest.getQuery());

      TimeSeriesLogicalPlanResult logicalPlanResult = _queryEnvironment.buildLogicalPlan(timeSeriesRequest);
      // If there are no buckets in the logical plan, return an empty response.
      if (logicalPlanResult.getTimeBuckets().getNumBuckets() == 0) {
        timeSeriesBlock = new TimeSeriesBlock(logicalPlanResult.getTimeBuckets(), new HashMap<>());
        return timeSeriesBlock;
      }
      TimeSeriesDispatchablePlan dispatchablePlan =
          _queryEnvironment.buildPhysicalPlan(timeSeriesRequest, requestContext, logicalPlanResult);
      validatePhysicalPlan(requesterIdentity, httpHeaders, dispatchablePlan, requestContext);

      timeSeriesBlock = _queryDispatcher.submitAndGet(requestContext.getRequestId(), dispatchablePlan,
          timeSeriesRequest.getTimeout().toMillis(), requestContext);

      TimeSeriesResponseMapper.setStatsInRequestContext(requestContext, timeSeriesBlock.getMetadata());
      setExceptionsFromBlockToRequestContext(timeSeriesBlock, requestContext);
      return timeSeriesBlock;
    } catch (Exception e) {
      QueryException qe;
      _brokerMetrics.addMeteredGlobalValue(BrokerMeter.TIME_SERIES_GLOBAL_QUERIES_FAILED, 1);
      if (isAccessDenied(e)) {
        // Let the caller answer with the authentication / authorization status rather than a query error
        requestContext.setErrorCode(QueryErrorCode.ACCESS_DENIED);
        throw (WebApplicationException) e;
      }
      if (e instanceof QueryException) {
        qe = (QueryException) e;
      } else {
        qe = new QueryException(QueryErrorCode.UNKNOWN, e.getClass().getSimpleName() + ": " + e.getMessage(), e);
      }
      requestContext.setErrorCode(qe.getErrorCode());
      throw qe;
    } finally {
      long endToEndTimeMs = System.currentTimeMillis() - queryStartTime;
      _brokerMetrics.addTimedValue(BrokerTimer.QUERY_TOTAL_TIME_MS, endToEndTimeMs, TimeUnit.MILLISECONDS);
      _brokerQueryEventListener.onQueryCompletion(requestContext);
      if (timeSeriesBlock != null) {
        timeSeriesBlock.getMetadata().put(DataTable.MetadataKey.TIME_USED_MS.getName(), String.valueOf(endToEndTimeMs));
      }
    }
  }

  private void setExceptionsFromBlockToRequestContext(TimeSeriesBlock timeSeriesBlock, RequestContext requestContext) {
    List<QueryException> exceptions = timeSeriesBlock.getExceptions();
    if (exceptions != null && !exceptions.isEmpty()) {
      // Set the first exception's error code in the request context
      requestContext.setErrorCode(exceptions.get(0).getErrorCode());
      requestContext.setProcessingExceptions(exceptions.stream().map(QueryException::getMessage)
        .collect(Collectors.toList()));
    }
  }

  @Override
  public Map<Long, String> getRunningQueries() {
    // TODO: Implement this.
    return Map.of();
  }

  @Override
  public boolean cancelQuery(long queryId, int timeoutMs, Executor executor, HttpClientConnectionManager connMgr,
      Map<String, Integer> serverResponses)
      throws Exception {
    // TODO: Implement this.
    return false;
  }

  @Override
  public boolean cancelQueryByClientId(String clientQueryId, int timeoutMs, Executor executor,
      HttpClientConnectionManager connMgr, Map<String, Integer> serverResponses)
      throws Exception {
    // TODO: Implement this.
    return false;
  }

  private RangeTimeSeriesRequest buildRangeTimeSeriesRequest(String language, String queryParamString,
      Map<String, String> queryParams)
      throws URISyntaxException {
    Map<String, String> mergedParams = new HashMap<>(queryParams);
    // If queryParams is empty, parse the queryParamString to extract parameters.
    if (queryParams.isEmpty()) {
      URLEncodedUtils.parse(new URI("http://localhost?" + queryParamString), "UTF-8")
          .forEach(pair -> mergedParams.putIfAbsent(pair.getName(), pair.getValue()));
    }

    String query = mergedParams.get("query");
    Long startTs = parseLongSafe(mergedParams.get("start"));
    Long endTs = parseLongSafe(mergedParams.get("end"));
    Long stepSeconds = getStepSeconds(mergedParams.get("step"));
    Duration timeout = StringUtils.isNotBlank(mergedParams.get("timeout"))
        ? HumanReadableDuration.from(mergedParams.get("timeout")) : Duration.ofMillis(_brokerTimeoutMs);
    Map<String, String> queryOptions = parseQueryOptionsFromJson(mergedParams.get("queryOptions"));
    Preconditions.checkNotNull(query, "Query cannot be null");
    Preconditions.checkNotNull(startTs, "Start time cannot be null");
    Preconditions.checkNotNull(endTs, "End time cannot be null");
    Preconditions.checkState(stepSeconds != null && stepSeconds > 0, "Step must be a positive integer");

    return new RangeTimeSeriesRequest(language, query, startTs, endTs, stepSeconds, timeout,
        parseIntOrDefault(mergedParams.get("limit"), RangeTimeSeriesRequest.DEFAULT_SERIES_LIMIT),
        parseIntOrDefault(mergedParams.get("numGroupsLimit"), RangeTimeSeriesRequest.DEFAULT_NUM_GROUPS_LIMIT),
        queryParamString, queryOptions
    );
  }

  private Map<String, String> parseQueryOptionsFromJson(String queryOptionsJson) {
    if (queryOptionsJson == null || queryOptionsJson.isEmpty()) {
      return Map.of();
    }
    try {
      return JsonUtils.stringToObject(queryOptionsJson, new TypeReference<>() { });
    } catch (Exception e) {
      LOGGER.warn("Failed to parse queryOptions JSON: {}", queryOptionsJson, e);
      return Map.of();
    }
  }

  private Long parseLongSafe(String value) {
    return value != null ? Long.parseLong(value) : null;
  }

  private int parseIntOrDefault(String value, int defaultValue) {
    return value != null ? Integer.parseInt(value) : defaultValue;
  }

  public static Long getStepSeconds(@Nullable String step) {
    if (step == null) {
      return DEFAULT_STEP_SECONDS;
    }
    try {
      return Long.parseLong(step);
    } catch (NumberFormatException ignored) {
    }
    return HumanReadableDuration.from(step).getSeconds();
  }

  /**
   * First-stage access control check for the request.
   * This method checks if the requester has access to the broker to prevent unauthenticated requests from
   * using up resources.
   * Secondary table-level access control checks will be performed later.
   *
   * @param requesterIdentity The identity of the requester.
   */
  private void firstStageAccessControlCheck(RequesterIdentity requesterIdentity) {
    AccessControl accessControl = _accessControlFactory.create();
    AuthorizationResult authorizationResult = accessControl.authorize(requesterIdentity);
    if (!authorizationResult.hasAccess()) {
      _brokerMetrics.addMeteredGlobalValue(BrokerMeter.REQUEST_DROPPED_DUE_TO_ACCESS_ERROR, 1);
      throw new WebApplicationException("Permission denied. " + authorizationResult.getFailureMessage(),
        Response.Status.FORBIDDEN);
    }
  }

  private void validatePhysicalPlan(@Nullable RequesterIdentity requesterIdentity, HttpHeaders httpHeaders,
      TimeSeriesDispatchablePlan dispatchablePlan, RequestContext requestContext) {
    // check authorization for table
    authorizeTableAccess(requesterIdentity, httpHeaders, dispatchablePlan.getTableNames(), requestContext);
    // validate column names for all LeafTimeSeriesPlanNode in the physical plan
    validatePhysicalPlanColumns(dispatchablePlan);
  }

  private void validatePhysicalPlanColumns(TimeSeriesDispatchablePlan dispatchablePlan) {
    for (BaseTimeSeriesPlanNode serverFragmentRoot : dispatchablePlan.getServerFragments()) {
      // traverse tree and validate all LeafTimeSeriesPlanNode has valid columns
      Stack<BaseTimeSeriesPlanNode> nodeStack = new Stack<>();
      nodeStack.push(serverFragmentRoot);
      while (!nodeStack.isEmpty()) {
        BaseTimeSeriesPlanNode currNode = nodeStack.pop();
        if (currNode instanceof LeafTimeSeriesPlanNode) {
          String rawTableName = TableNameBuilder.extractRawTableName(
              ((LeafTimeSeriesPlanNode) currNode).getTableName());
          validateColumnNames((LeafTimeSeriesPlanNode) currNode, _tableCache.getSchema(rawTableName));
        }
        for (BaseTimeSeriesPlanNode child : currNode.getInputs()) {
          nodeStack.push(child);
        }
      }
    }
    if (dispatchablePlan.getBrokerFragment() instanceof LeafTimeSeriesPlanNode) {
      String rawTableName = TableNameBuilder.extractRawTableName(
          ((LeafTimeSeriesPlanNode) dispatchablePlan.getBrokerFragment()).getTableName());
      validateColumnNames((LeafTimeSeriesPlanNode) dispatchablePlan.getBrokerFragment(),
          _tableCache.getSchema(rawTableName));
    }
  }

  /**
   * Helper function that takes a @Code{LeafTimeSeriesPlanNode} and validates the column names used
   * in the filter, groupBy, value etc. expressions
   * @param leafNode
   */
  static void validateColumnNames(LeafTimeSeriesPlanNode leafNode, Schema tableSchema) {
    String tableName = TableNameBuilder.extractRawTableName(leafNode.getTableName());
    Preconditions.checkNotNull(tableSchema, "Schema for Table " + tableName + " not found");
    String filterExpr = leafNode.getFilterExpression();
    String valueExpr = leafNode.getValueExpression();
    List<String> groupByExprs = leafNode.getGroupByExpressions();
    String timeCol = leafNode.getTimeColumn();
    // validate time column
    validateColumnsInExpression(timeCol, tableName, tableSchema);
    // validate value expression columns
    validateColumnsInExpression(valueExpr, tableName, tableSchema);
    // validate group by Expressions
    for (var groupByExpr : groupByExprs) {
      validateColumnsInExpression(groupByExpr, tableName, tableSchema);
    }
    if (!StringUtils.isBlank(filterExpr)) {
      // validate filter expression
      FilterContext filterContext =
          RequestContextUtils.getFilter(CalciteSqlParser.compileToExpression(filterExpr));
      Set<String> colsInFilterExpr = new HashSet<>();
      filterContext.getColumns(colsInFilterExpr);
      for (String col : colsInFilterExpr) {
        if (!tableSchema.hasColumn(col)) {
          throw QueryErrorCode.UNKNOWN_COLUMN.asException(
              String.format("Column '%s' in filter expression '%s' not found in table schema for table '%s'",
                  col, filterExpr, tableName));
        }
      }
    }
  }

  private static void validateColumnsInExpression(String expressionString, String tableName, Schema tableSchema) {
    if (StringUtils.isBlank(expressionString)) {
      return;
    }
    ExpressionContext expression = RequestContextUtils.getExpression(expressionString);
    Set<String> colsInExpr = new HashSet<>();
    expression.getColumns(colsInExpr);
    for (String col : colsInExpr) {
      if (!tableSchema.hasColumn(col)) {
        throw QueryErrorCode.UNKNOWN_COLUMN.asException(
            String.format("Column '%s' in expression '%s' not found in table schema for table '%s'",
            col, expressionString, tableName));
      }
    }
  }

  /// Returns whether the exception is an authentication (401) or authorization (403) failure.
  @VisibleForTesting
  static boolean isAccessDenied(Exception e) {
    if (!(e instanceof WebApplicationException)) {
      return false;
    }
    int status = ((WebApplicationException) e).getResponse().getStatus();
    return status == Response.Status.UNAUTHORIZED.getStatusCode()
        || status == Response.Status.FORBIDDEN.getStatusCode();
  }

  /// Table-level access control for the tables a time-series query reads, recording a denial on the request.
  private void authorizeTableAccess(@Nullable RequesterIdentity requesterIdentity, @Nullable HttpHeaders httpHeaders,
      Collection<String> tableNames, RequestContext requestContext) {
    try {
      checkTableAccess(_accessControlFactory.create(), requesterIdentity, httpHeaders, tableNames,
          _enableRowColumnLevelAuth);
    } catch (WebApplicationException e) {
      _brokerMetrics.addMeteredGlobalValue(BrokerMeter.REQUEST_DROPPED_DUE_TO_ACCESS_ERROR, 1);
      requestContext.setErrorCode(QueryErrorCode.ACCESS_DENIED);
      throw e;
    }
  }

  /// Checks that the requester may query every table in `tableNames`, the same way SQL queries are checked: the
  /// requester's table scope ([AccessControl#authorize(RequesterIdentity, Set)], which BasicAuth implements) and the
  /// fine-grained per-table hook. Names are reduced to raw table names first, since a time-series query may name a
  /// table with its type suffix while table scopes list raw names. With row/column level auth enabled, a table that
  /// carries a row filter for the requester is rejected: the time-series engine cannot apply row filters, so
  /// answering would return rows the requester is not allowed to see.
  ///
  /// @throws WebApplicationException with status 403 when access is denied
  @VisibleForTesting
  static void checkTableAccess(AccessControl accessControl, @Nullable RequesterIdentity requesterIdentity,
      @Nullable HttpHeaders httpHeaders, Collection<String> tableNames, boolean rowColumnLevelAuth) {
    Set<String> rawTableNames = new TreeSet<>();
    for (String tableName : tableNames) {
      rawTableNames.add(TableNameBuilder.extractRawTableName(tableName));
    }
    if (rawTableNames.isEmpty()) {
      return;
    }
    Set<String> deniedTables =
        new TreeSet<>(accessControl.authorize(requesterIdentity, rawTableNames).getFailedTables());
    for (String rawTableName : rawTableNames) {
      if (!accessControl.hasAccess(httpHeaders, TargetType.TABLE, rawTableName, Actions.Table.QUERY)) {
        deniedTables.add(rawTableName);
      }
    }
    if (!deniedTables.isEmpty()) {
      throw new WebApplicationException("Permission denied. Access denied to tables: " + deniedTables,
          Response.Status.FORBIDDEN);
    }
    if (rowColumnLevelAuth) {
      for (String rawTableName : rawTableNames) {
        List<String> rowFilters =
            accessControl.getRowColFilters(requesterIdentity, rawTableName).getRLSFilters().orElse(null);
        if (rowFilters != null && !rowFilters.isEmpty()) {
          // The access checks of the tables allowed the query: audit the refusal, or it would look allowed
          auditDenied(accessControl, requesterIdentity, rawTableName, AccessEnforcer.TIME_SERIES_QUERY_ACTION,
              "row filters apply to table " + rawTableName + ", which time-series queries cannot apply");
          throw new WebApplicationException("Permission denied. Table " + rawTableName
              + " has row-level filters for this user, which time-series queries cannot apply",
              Response.Status.FORBIDDEN);
        }
      }
    }
  }

  /// Returns the tables read by the leaf nodes of a logical time-series plan.
  @VisibleForTesting
  static Set<String> collectTableNames(BaseTimeSeriesPlanNode planNode) {
    Set<String> tableNames = new TreeSet<>();
    Stack<BaseTimeSeriesPlanNode> stack = new Stack<>();
    stack.push(planNode);
    while (!stack.isEmpty()) {
      BaseTimeSeriesPlanNode node = stack.pop();
      if (node instanceof LeafTimeSeriesPlanNode) {
        tableNames.add(((LeafTimeSeriesPlanNode) node).getTableName());
      }
      node.getInputs().forEach(stack::push);
    }
    return tableNames;
  }

  @Override
  public BrokerResponse handleExplainTimeSeriesRequest(String lang, String rawQueryParamString,
      Map<String, String> queryParams) {
    // No requester: only an allow-all access control lets this through.
    return handleExplainTimeSeriesRequest(lang, rawQueryParamString, queryParams, null, null);
  }

  /// Explains a time-series query after the same authentication and table checks as running it, since the plan
  /// reveals which tables and columns the query touches.
  @Override
  public BrokerResponse handleExplainTimeSeriesRequest(String lang, String rawQueryParamString,
      Map<String, String> queryParams, @Nullable RequesterIdentity requesterIdentity,
      @Nullable HttpHeaders httpHeaders) {
    firstStageAccessControlCheck(requesterIdentity);
    try {
      RangeTimeSeriesRequest request = buildRangeTimeSeriesRequest(lang, rawQueryParamString, queryParams);
      TimeSeriesLogicalPlanResult planResult = _queryEnvironment.buildLogicalPlan(request);
      authorizeTableAccess(requesterIdentity, httpHeaders, collectTableNames(planResult.getPlanNode()),
          new DefaultRequestContext());
      String plan = explainPlanTree(planResult.getPlanNode(), new StringBuilder(), 0).toString();
      DataSchema schema = new DataSchema(new String[]{"QUERY", "PLAN"},
          new DataSchema.ColumnDataType[]{DataSchema.ColumnDataType.STRING, DataSchema.ColumnDataType.STRING});
      BrokerResponseNative response = BrokerResponseNative.empty();
      response.setResultTable(new ResultTable(schema, Collections.singletonList(new Object[]{request.getQuery(),
        plan})));
      return response;
    } catch (URISyntaxException e) {
      throw new QueryException(QueryErrorCode.TIMESERIES_PARSING, "Error building RangeTimeSeriesRequest", e);
    }
  }

  private static StringBuilder explainPlanTree(BaseTimeSeriesPlanNode node, StringBuilder sb, int depth) {
    if (depth > 0) {
      sb.append("\n").append("  ".repeat(depth));
    }
    sb.append(node.getExplainName());
    for (BaseTimeSeriesPlanNode child : node.getInputs()) {
      explainPlanTree(child, sb, depth + 1);
    }
    return sb;
  }
}
