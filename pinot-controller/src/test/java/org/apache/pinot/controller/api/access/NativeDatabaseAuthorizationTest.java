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
package org.apache.pinot.controller.api.access;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.apache.pinot.common.exception.HttpErrorStatusException;
import org.apache.pinot.controller.ControllerConf;
import org.apache.pinot.controller.helix.ControllerTest;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;


/// The database endpoints with [PinotAuthAccessControlFactory] and native rules, through the real request filter: a
/// principal granted one database (`tables=db1.*`) manages that database, without a grant on the whole cluster, and
/// nothing else; a principal with an excluded table in the database, or only some of its tables, does not.
public class NativeDatabaseAuthorizationTest extends ControllerTest {
  private static final String RULES = "pinot.authz.native.";

  @BeforeClass
  public void setUp()
      throws Exception {
    startZk();
    Map<String, Object> config = getDefaultControllerConfiguration();
    config.put(ControllerConf.ACCESS_CONTROL_FACTORY_CLASS, PinotAuthAccessControlFactory.class.getName());
    config.put("pinot.auth.method", "basic");
    config.put("pinot.auth.basic.principals", "owner,reader,partial,excluded");
    for (String user : new String[]{"owner", "reader", "partial", "excluded"}) {
      config.put("pinot.auth.basic.principals." + user + ".password", user + "-pw");
    }
    config.put(RULES + "rules", "owner,reader,partial,excluded");
    config.put(RULES + "rule.owner.users", "owner");
    config.put(RULES + "rule.owner.permissions", "READ,UPDATE,DELETE");
    config.put(RULES + "rule.owner.tables", "db1.*");
    config.put(RULES + "rule.reader.users", "reader");
    config.put(RULES + "rule.reader.permissions", "READ");
    config.put(RULES + "rule.reader.tables", "db1.*");
    config.put(RULES + "rule.partial.users", "partial");
    config.put(RULES + "rule.partial.permissions", "READ,UPDATE,DELETE");
    config.put(RULES + "rule.partial.tables", "db1.orders");
    config.put(RULES + "rule.excluded.users", "excluded");
    config.put(RULES + "rule.excluded.permissions", "READ,UPDATE,DELETE");
    config.put(RULES + "rule.excluded.tables", "db1.*");
    config.put(RULES + "rule.excluded.excludeTables", "db1.secret");
    startController(config);
  }

  @AfterClass
  public void tearDown() {
    stopController();
    stopZk();
  }

  private static Map<String, String> as(String user, String database) {
    Map<String, String> headers = new HashMap<>();
    headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(
        (user + ":" + user + "-pw").getBytes(StandardCharsets.UTF_8)));
    if (database != null) {
      headers.put("database", database);
    }
    return headers;
  }

  @Test
  public void testDatabaseGrantManagesItsDatabase()
      throws IOException {
    String db1 = _controllerBaseApiUrl + "/databases/db1";
    sendGetRequest(db1 + "/quotas", as("owner", "db1"));
    sendPostRequest(db1 + "/quotas?maxQueriesPerSecond=10", null, as("owner", "db1"));
    sendDeleteRequest(db1 + "?dryRun=true", as("owner", null));

    // Another database, and the cluster, stay out of reach
    String db2 = _controllerBaseApiUrl + "/databases/db2";
    assertStatus(403, () -> sendGetRequest(db2 + "/quotas", as("owner", "db2")));
    assertStatus(403, () -> sendPostRequest(db2 + "/quotas?maxQueriesPerSecond=10", null, as("owner", "db2")));
    assertStatus(403, () -> sendDeleteRequest(db2 + "?dryRun=true", as("owner", null)));
    assertStatus(403, () -> sendGetRequest(_controllerBaseApiUrl + "/databases", as("owner", null)));
  }

  @Test
  public void testDatabaseRequestsNeedTheirPermission() {
    String db1 = _controllerBaseApiUrl + "/databases/db1";
    // READ on the database reads its quotas, and changes nothing
    try {
      sendGetRequest(db1 + "/quotas", as("reader", "db1"));
    } catch (IOException e) {
      fail("Expected success, got " + e);
    }
    assertStatus(403, () -> sendPostRequest(db1 + "/quotas?maxQueriesPerSecond=10", null, as("reader", "db1")));
    assertStatus(403, () -> sendDeleteRequest(db1 + "?dryRun=true", as("reader", null)));
  }

  @Test
  public void testTableScopedGrantsDoNotCoverTheDatabase() {
    String db1 = _controllerBaseApiUrl + "/databases/db1";
    for (String user : new String[]{"partial", "excluded"}) {
      assertStatus(403, () -> sendGetRequest(db1 + "/quotas", as(user, "db1")));
      assertStatus(403, () -> sendPostRequest(db1 + "/quotas?maxQueriesPerSecond=10", null, as(user, "db1")));
      assertStatus(403, () -> sendDeleteRequest(db1 + "?dryRun=true", as(user, null)));
    }
  }

  private static void assertStatus(int expectedStatus, IoRequest request) {
    try {
      request.send();
      fail("Expected HTTP status " + expectedStatus);
    } catch (IOException e) {
      assertTrue(e.getCause() instanceof HttpErrorStatusException, "Unexpected failure: " + e);
      assertEquals(((HttpErrorStatusException) e.getCause()).getStatusCode(), expectedStatus, e.getMessage());
    }
  }

  @FunctionalInterface
  private interface IoRequest {
    void send()
        throws IOException;
  }
}
