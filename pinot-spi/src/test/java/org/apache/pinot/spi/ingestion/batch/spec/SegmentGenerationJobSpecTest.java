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
package org.apache.pinot.spi.ingestion.batch.spec;

import java.util.LinkedHashMap;
import java.util.Map;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;


/// [SegmentGenerationJobSpec#toJSONString(boolean)] leaves credentials out of the JSON used for logging.
public class SegmentGenerationJobSpecTest {

  private static SegmentGenerationJobSpec spec() {
    SegmentGenerationJobSpec spec = new SegmentGenerationJobSpec();
    spec.setJobType("SegmentCreationAndTarPush");
    spec.setAuthToken("Basic dG9rZW4tdmFsdWU=");
    Map<String, String> authConfig = new LinkedHashMap<>();
    authConfig.put("provider.class", "org.example.ClientCredentialsAuthProvider");
    authConfig.put("client.id", "ingest-client");
    authConfig.put("client.secret", "client-secret-value");
    authConfig.put("token.url", "https://idp.example.com/token");
    authConfig.put("static.token", "static-token-value");
    authConfig.put("keystore.Password", "keystore-password-value");
    authConfig.put("private.key", "private-key-value");
    authConfig.put("credentials", "credentials-value");
    authConfig.put("auth.clientSecret", "camel-case-secret-value");
    authConfig.put("scope", "pinot-ingest");
    spec.setAuthConfig(authConfig);
    return spec;
  }

  @Test
  public void testSensitiveKeysAreRemoved() {
    String json = spec().toJSONString(true);
    for (String secret : new String[]{"dG9rZW4tdmFsdWU=", "client-secret-value", "static-token-value",
        "keystore-password-value", "private-key-value", "credentials-value",
        "camel-case-secret-value"}) {
      assertFalse(json.contains(secret), secret + " in " + json);
    }
    // Non-secret settings stay visible for debugging
    assertTrue(json.contains("ingest-client"), json);
    assertTrue(json.contains("https://idp.example.com/token"), json);
    assertTrue(json.contains("org.example.ClientCredentialsAuthProvider"), json);
    assertTrue(json.contains("pinot-ingest"), json);
    assertTrue(json.contains("\"client.secret\" : \"*****\""), json);
  }

  @Test
  public void testFullJsonAndSpecUnchanged() {
    SegmentGenerationJobSpec spec = spec();
    spec.toJSONString(true);
    // Masking works on a copy: the spec keeps the real values the job needs
    assertEquals(spec.getAuthConfig().get("client.secret"), "client-secret-value");
    assertEquals(spec.getAuthToken(), "Basic dG9rZW4tdmFsdWU=");
    String json = spec.toJSONString(false);
    assertTrue(json.contains("client-secret-value"), json);
    assertTrue(json.contains("dG9rZW4tdmFsdWU="), json);
  }
}
