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
package org.apache.pinot.segment.local.upsert;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import org.apache.commons.io.FileUtils;
import org.apache.pinot.segment.local.data.manager.TableDataManager;
import org.apache.pinot.segment.local.rocksdb.MetadataCodec;
import org.apache.pinot.segment.local.rocksdb.PrimaryKeyLocationStore;
import org.apache.pinot.segment.local.rocksdb.RocksDBMetadataStoreConfig;
import org.apache.pinot.segment.local.rocksdb.RocksDBRecoveryManifest;
import org.apache.pinot.segment.spi.IndexSegment;
import org.apache.pinot.spi.config.table.HashFunction;
import org.apache.pinot.spi.config.table.TableConfig;
import org.apache.pinot.spi.data.Schema;
import org.testng.annotations.Test;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;


public class RocksDBRecoveryTest {
  private static final byte[] KEY = "k".getBytes(StandardCharsets.UTF_8);
  // A real encoded value pointing at the manifest segment id 1.
  private static final byte[] VALUE = MetadataCodec.encodeUpsertValue(1, 0, 4.5);

  @Test
  public void testRestartReopensTheCheckpointWhenSegmentsMatch()
      throws Exception {
    File tempDir = Files.createTempDirectory("rocksdb-recovery").toFile();
    try {
      UpsertContext context = context(tempDir);
      RocksDBMetadataStoreConfig config = RocksDBMetadataStoreConfig.from(null,
          Map.of("rocksdb.dataDir", new File(tempDir, "data").getAbsolutePath()));
      RocksDBPartitionUpsertMetadataManager manager =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      manager._store.getPartitionStore().put(0, KEY, VALUE);
      manager._store.getPartitionStore().checkpoint(new RocksDBRecoveryManifest(manager.recoveryFingerprint(), 4.5, 1,
          2, Map.of("seg", new RocksDBRecoveryManifest.Segment(5L, 1, 1))));
      close(manager);

      RocksDBPartitionUpsertMetadataManager restarted =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      try {
        assertNull(restarted._store.getPartitionStore().get(0, KEY));
        assertTrue(restarted.tryRecover(Map.of("seg", 5L)));
        assertEquals(restarted._store.getPartitionStore().get(0, KEY), VALUE);
        assertEquals(restarted._store.getNumPrimaryKeys(), 1);
        assertEquals(restarted.getWatermark(), 4.5);
      } finally {
        close(restarted);
      }

      RocksDBPartitionUpsertMetadataManager mismatched =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      try {
        assertFalse(mismatched.tryRecover(Map.of("seg", 6L)));
        assertNull(mismatched._store.getPartitionStore().get(0, KEY));
      } finally {
        close(mismatched);
      }
    } finally {
      FileUtils.deleteDirectory(tempDir);
    }
  }

  /**
   * Regression test for the consuming-segment id reuse bug: a checkpoint written while a consuming segment held keys
   * leaves keys whose segment id is not in the manifest. Recovery must drop those keys and hand out new ids above the
   * manifest high-water mark, so the re-created consuming segment's id is never shared with a stale key.
   */
  @Test
  public void testRecoveryPurgesUnboundKeysAndReservesNextId()
      throws Exception {
    File tempDir = Files.createTempDirectory("rocksdb-recovery-id-reuse").toFile();
    try {
      UpsertContext context = context(tempDir);
      RocksDBMetadataStoreConfig config = RocksDBMetadataStoreConfig.from(null,
          Map.of("rocksdb.dataDir", new File(tempDir, "data").getAbsolutePath()));
      RocksDBPartitionUpsertMetadataManager manager =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      byte[] boundKey = "bound".getBytes(StandardCharsets.UTF_8);
      byte[] consumingKey = "consuming".getBytes(StandardCharsets.UTF_8);
      byte[] boundValue = MetadataCodec.encodeUpsertValue(1, 0, 1L);
      manager._store.getPartitionStore().put(0, boundKey, boundValue);
      // Id 7 was handed to the consuming segment when the checkpoint was taken; the manifest only lists segment id 1.
      manager._store.getPartitionStore().put(0, consumingKey, MetadataCodec.encodeUpsertValue(7, 0, 2L));
      manager._store.putPrevious(consumingKey, new PrimaryKeyLocationStore.Location(mock(IndexSegment.class), 0, 2L));
      manager._store.getPartitionStore().checkpoint(new RocksDBRecoveryManifest(manager.recoveryFingerprint(), 4.5, 2,
          7, Map.of("seg", new RocksDBRecoveryManifest.Segment(5L, 1, 1))));
      close(manager);

      RocksDBPartitionUpsertMetadataManager restarted =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      try {
        assertTrue(restarted.tryRecover(Map.of("seg", 5L)));
        assertEquals(restarted._store.getPartitionStore().get(0, boundKey), boundValue);
        assertNull(restarted._store.getPartitionStore().get(0, consumingKey));
        assertEquals(restarted._store.getNumPrimaryKeys(), 1);
        // previous entries are dropped on recovery, matching the in-memory managers which start with an empty map.
        assertNull(restarted._store.getPartitionStore().get(PrimaryKeyLocationStore.PREVIOUS, consumingKey));
        // New ids start above the checkpoint's high-water mark, so the re-created consuming segment never gets id 7.
        assertEquals(restarted._store.getSegmentRegistry().getNextId(), 7);
        IndexSegment newSegment = mock(IndexSegment.class);
        assertEquals(restarted._store.getSegmentRegistry().getOrAssignId(newSegment), 7);
        assertEquals(restarted._store.getSegmentRegistry().getNextId(), 8);
      } finally {
        close(restarted);
      }
    } finally {
      FileUtils.deleteDirectory(tempDir);
    }
  }

  /**
   * Regression test for the pinned-retired-segment bug: the manifest must record PRIMARY references only. A PREVIOUS
   * entry is cleared on recovery, so a count that included it would keep the segment pinned after retirement, forever
   * when metadataTTL is off.
   */
  @Test
  public void testRecoveredRefCountExcludesPreviousEntries()
      throws Exception {
    File tempDir = Files.createTempDirectory("rocksdb-recovery-refcount").toFile();
    try {
      UpsertContext context = context(tempDir);
      RocksDBMetadataStoreConfig config = RocksDBMetadataStoreConfig.from(null,
          Map.of("rocksdb.dataDir", new File(tempDir, "data").getAbsolutePath()));
      RocksDBPartitionUpsertMetadataManager manager =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      byte[] key = "k".getBytes(StandardCharsets.UTF_8);
      IndexSegment segment = mock(IndexSegment.class);
      manager._store.put(key, new PrimaryKeyLocationStore.Location(segment, 0, 1L));
      int id = manager._store.getSegmentRegistry().getId(segment);
      manager._store.putPrevious(key, new PrimaryKeyLocationStore.Location(segment, 1, 2L));
      long primaryRefs = manager._store.getSegmentRegistry().getPrimaryRefCount(id);
      assertEquals(primaryRefs, 1);
      manager._store.getPartitionStore().checkpoint(new RocksDBRecoveryManifest(manager.recoveryFingerprint(), 4.5, 1,
          id + 1, Map.of("seg", new RocksDBRecoveryManifest.Segment(5L, id, primaryRefs))));
      close(manager);

      RocksDBPartitionUpsertMetadataManager restarted =
          new RocksDBPartitionUpsertMetadataManager("t_REALTIME", 0, context, config);
      try {
        assertTrue(restarted.tryRecover(Map.of("seg", 5L)));
        IndexSegment recoveredSegment = mock(IndexSegment.class);
        restarted._store.getSegmentRegistry().bind(recoveredSegment, id, primaryRefs);
        assertEquals(restarted._store.getSegmentRegistry().getRefCount(id), 1);
        // Deleting the only primary key releases the retired segment without waiting for a TTL scan.
        restarted._store.compute(key, (k, current) -> null);
        restarted._store.getSegmentRegistry().retire(recoveredSegment);
        assertNull(restarted._store.getSegmentRegistry().getSegment(id));
        assertEquals(restarted._store.getSegmentRegistry().getNumRetired(), 0);
      } finally {
        close(restarted);
      }
    } finally {
      FileUtils.deleteDirectory(tempDir);
    }
  }

  private static UpsertContext context(File tempDir) {
    TableDataManager tableDataManager = mock(TableDataManager.class);
    when(tableDataManager.getTableDataDir()).thenReturn(new File(tempDir, "table"));
    return new UpsertContext.Builder().setTableConfig(mock(TableConfig.class)).setSchema(mock(Schema.class))
        .setTableDataManager(tableDataManager).setPrimaryKeyColumns(List.of("id"))
        .setComparisonColumns(List.of("ts")).setHashFunction(HashFunction.NONE).setEnableSnapshot(true)
        .build();
  }

  private static void close(RocksDBPartitionUpsertMetadataManager manager) {
    try {
      manager.stop();
      manager.close();
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }
}
