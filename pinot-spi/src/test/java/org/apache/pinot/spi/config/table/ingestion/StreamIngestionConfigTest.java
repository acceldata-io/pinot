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
package org.apache.pinot.spi.config.table.ingestion;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.apache.pinot.spi.utils.Enablement;
import org.apache.pinot.spi.utils.JsonUtils;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;


public class StreamIngestionConfigTest {

  @Test
  public void testOomProtectionNotSerializedWhenUnset() {
    StreamIngestionConfig config = new StreamIngestionConfig(Collections.singletonList(Map.of("streamType", "kafka")));
    assertFalse(config.toJsonString().contains("oomProtection"));
    assertNull(config.getOomProtectionRaw());
    assertEquals(config.getOomProtection(), Enablement.DEFAULT);
  }

  @Test
  public void testOomProtectionRoundTrip() {
    for (Enablement value : List.of(Enablement.ENABLE, Enablement.DISABLE, Enablement.DEFAULT)) {
      StreamIngestionConfig config =
          new StreamIngestionConfig(Collections.singletonList(Map.of("streamType", "kafka")));
      config.setOomProtection(value);
      String json = config.toJsonString();
      assertTrue(json.contains("\"oomProtection\":\"" + value.name() + "\""), json);
      try {
        StreamIngestionConfig parsed = JsonUtils.stringToObject(json, StreamIngestionConfig.class);
        assertEquals(parsed.getOomProtectionRaw(), value);
        assertEquals(parsed.getOomProtection(), value);
      } catch (Exception e) {
        throw new RuntimeException(e);
      }
    }

    StreamIngestionConfig cleared = new StreamIngestionConfig(Collections.singletonList(Map.of("streamType", "kafka")));
    cleared.setOomProtection(Enablement.ENABLE);
    cleared.setOomProtection(null);
    assertFalse(cleared.toJsonString().contains("oomProtection"));
    assertEquals(cleared.getOomProtection(), Enablement.DEFAULT);
  }
}
