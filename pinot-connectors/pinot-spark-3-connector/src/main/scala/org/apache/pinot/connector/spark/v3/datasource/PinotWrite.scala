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

import org.apache.pinot.connector.spark.common.{HttpStatusCodeException, PinotClusterClient,
  PinotDataSourceWriteOptions, PinotException}
import org.apache.pinot.spi.data.Schema
import org.apache.spark.sql.connector.write.{BatchWrite, DataWriterFactory, LogicalWriteInfo, PhysicalWriteInfo, Write, WriterCommitMessage}
import org.apache.spark.sql.types.StructType

class PinotWrite(
                  logicalWriteInfo: LogicalWriteInfo
                ) extends Write with BatchWrite {
  private[pinot] val writeOptions: PinotDataSourceWriteOptions = PinotDataSourceWriteOptions.from(logicalWriteInfo.options())
  private[pinot] val writeSchema: StructType = logicalWriteInfo.schema()
  private[pinot] val pinotSchema: Schema = SparkToPinotTypeTranslator.translate(
    writeSchema, writeOptions.tableName, writeOptions.timeColumnName, writeOptions.timeFormat, writeOptions.timeGranularity)

  if (writeOptions.controller != null && writeOptions.controller.nonEmpty) {
    validateAgainstExistingTable()
  }

  /**
   * A path-only write cannot see the table. When `controller` is set, reject a DataFrame
   * that would store a different type than the column Pinot already has. HTTP 404 means
   * the table schema does not exist yet, so the DataFrame schema is used. Authentication
   * failures, other HTTP errors, and connection failures fail the write.
   */
  private def validateAgainstExistingTable(): Unit = {
    val tableSchema = try {
      PinotClusterClient.getTableSchema(writeOptions.controller, writeOptions.tableName)
    } catch {
      case e: PinotException if isNotFound(e) => return
    }
    val problems = SparkToPinotTypeTranslator.findIncompatibleColumns(
      writeSchema, tableSchema, writeOptions.tableName, writeOptions.timeColumnName,
      writeOptions.timeFormat, writeOptions.timeGranularity)
    if (problems.nonEmpty) {
      throw new IllegalArgumentException(problems.mkString("; "))
    }
  }

  private def isNotFound(exception: PinotException): Boolean = {
    var cause = exception.throwable
    while (cause != null) {
      cause match {
        case status: HttpStatusCodeException if status.isStatusCodeNotFound => return true
        case other => cause = other.getCause
      }
    }
    false
  }

  override def createBatchWriterFactory(physicalWriteInfo: PhysicalWriteInfo): DataWriterFactory = {
    // capture the values to allow lambda serialization
    val _writeOptions = writeOptions
    val _writeSchema = writeSchema
    val _pinotSchema = pinotSchema

    (partitionId: Int, taskId: Long) => {
      new PinotDataWriter(
        partitionId,
        taskId,
        _writeOptions,
        _writeSchema,
        _pinotSchema)
    }
  }

  override def toBatch: BatchWrite = this

  override def commit(messages: Array[WriterCommitMessage]): Unit = {
    messages.foreach(println)
  }

  override def abort(messages: Array[WriterCommitMessage]): Unit = {
    messages.foreach(println)
  }
}
