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
package org.apache.pinot.sql.parsers.rewriter;

import java.util.List;
import org.apache.pinot.common.request.Expression;
import org.apache.pinot.sql.parsers.CalciteSqlParser;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertNotSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


public class RlsUtilsTest {

  @Test
  public void testCombineRowFiltersRequiresAll() {
    assertEquals(RlsUtils.combineRowFilters("orders", List.of("region = 'south'")), "( region = 'south' )");
    assertEquals(RlsUtils.combineRowFilters("orders", List.of("region = 'south'", "amount < 100 OR vip = true")),
        "( region = 'south' ) AND ( amount < 100 OR vip = true )");
  }

  @Test
  public void testRowFilterThatDoesNotParseIsRefusedWithoutShowingIt() {
    RlsUtils.InvalidRowFilterException e = expectThrows(RlsUtils.InvalidRowFilterException.class,
        () -> RlsUtils.combineRowFilters("orders", List.of("region = 'south'", "AirlineID = = '19805'")));
    assertEquals(e.getRowFilter(), "AirlineID = = '19805'");
    assertTrue(e.getMessage().contains("orders"));
    assertFalse(e.getMessage().contains("= ="), "the message is for the client: " + e.getMessage());
  }

  /// A row filter is parsed once; every caller gets its own copy, equal to a fresh parse, that it may modify.
  @Test
  public void testCompiledRowFilterIsAPrivateCopy() {
    String filter = "region = 'south' AND amount < 100";
    Expression first = RlsUtils.compileRowFilter(filter);
    assertEquals(first, CalciteSqlParser.compileToExpression(filter));
    first.getFunctionCall().setOperator("OR");
    Expression second = RlsUtils.compileRowFilter(filter);
    assertNotSame(second, first);
    assertNotEquals(second, first);
    assertEquals(second, CalciteSqlParser.compileToExpression(filter));
  }

  /// A filter that does not parse is refused every time (never remembered as valid).
  @Test
  public void testInvalidRowFilterRefusedEveryTime() {
    for (int i = 0; i < 2; i++) {
      expectThrows(RlsUtils.InvalidRowFilterException.class,
          () -> RlsUtils.combineRowFilters("orders", List.of("AirlineID = = '19805'")));
    }
  }
}
