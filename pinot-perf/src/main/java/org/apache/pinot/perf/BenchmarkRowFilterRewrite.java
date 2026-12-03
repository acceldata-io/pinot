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

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.apache.pinot.common.request.PinotQuery;
import org.apache.pinot.sql.parsers.CalciteSqlParser;
import org.apache.pinot.sql.parsers.rewriter.RlsFiltersRewriter;
import org.apache.pinot.sql.parsers.rewriter.RlsUtils;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/// Per-query cost of applying a row filter in the single-stage broker (validate + rewrite), and of compiling the query.
@State(Scope.Benchmark)
@Fork(1)
@Warmup(iterations = 3, time = 2)
@Measurement(iterations = 5, time = 2)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class BenchmarkRowFilterRewrite {
  private static final String SQL = "SELECT COUNT(*) FROM orders";
  private static final List<String> FILTERS = List.of("region = 'south'");

  @Benchmark
  public Object compileQuery() {
    return CalciteSqlParser.compileToPinotQuery(SQL);
  }

  @Benchmark
  public Object compileFilterOnce() {
    return CalciteSqlParser.compileToExpression("region = 'south'");
  }

  /// What the broker does per row-filtered single-stage query: compile the query, then validate and apply the filter.
  @Benchmark
  public Object applyRowFilter()
      throws Exception {
    PinotQuery q = CalciteSqlParser.compileToPinotQuery(SQL);
    String combined = RlsUtils.combineRowFilters("orders", FILTERS);
    Map<String, String> options = q.getQueryOptions() == null ? new HashMap<>() : q.getQueryOptions();
    options.put(RlsUtils.buildRlsFilterKey("orders"), combined);
    q.setQueryOptions(options);
    CalciteSqlParser.queryRewrite(q, RlsFiltersRewriter.class);
    return q;
  }
}
