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
package org.apache.pinot.connector.spark.v3.datasource

import org.apache.pinot.connector.spark.common.{PinotClusterClient, PinotDataSourceReadOptions}
import org.apache.spark.sql.connector.catalog.{SupportsRead, SupportsWrite, Table, TableCapability}
import org.apache.spark.sql.connector.read.ScanBuilder
import org.apache.spark.sql.connector.write.{LogicalWriteInfo, WriteBuilder}
import org.apache.spark.sql.types.StructType
import org.apache.spark.sql.util.CaseInsensitiveStringMap

import java.util

import scala.collection.JavaConverters._

/**
 * PinotTable implements Spark's Table interface to expose a logical representation of a
 * Pinot table. This is the interface where Spark discovers table capabilities such as
 * 'SupportsRead'. For now Pinot tables only support batch reads.
 *
 * @param name    Pinot table name
 * @param schema  Schema provided by Spark. This can be different than table schema
 */
class PinotTable(name: String, schema: StructType) extends Table with SupportsRead with SupportsWrite {
  override def name(): String = name

  override def schema(): StructType = schema

  override def capabilities(): util.Set[TableCapability] = {
    util.EnumSet.of(TableCapability.BATCH_READ, TableCapability.BATCH_WRITE)
  }

  override def newScanBuilder(options: CaseInsensitiveStringMap): ScanBuilder = {
    val readParameters = PinotDataSourceReadOptions.from(options)
    rejectUnknownColumns(readParameters)
    new PinotScanBuilder(readParameters)
  }

  /**
   * A user-supplied schema is not checked by Spark against Pinot. A missing column makes
   * count() succeed (it does not project that column) and collect() return zero rows.
   */
  private def rejectUnknownColumns(readParameters: PinotDataSourceReadOptions): Unit = {
    val pinotSchema = PinotClusterClient.getTableSchema(
      readParameters.controller,
      readParameters.tableName,
      readParameters.useHttps,
      readParameters.authHeader,
      readParameters.authToken,
      readParameters.proxyEnabled)
    val knownColumns = pinotSchema.getColumnNames.asScala.map(_.toLowerCase).toSet
    val missing = schema.fieldNames.filterNot(name => knownColumns.contains(name.toLowerCase))
    if (missing.nonEmpty) {
      throw new IllegalArgumentException(
        "Column '" + missing.mkString("', '") +
          "' in the supplied schema does not exist in Pinot table '" + readParameters.tableName + "'")
    }
  }

  override def newWriteBuilder(info: LogicalWriteInfo): WriteBuilder = {
    new PinotWriteBuilder(null, info)
  }
}
