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

import org.apache.pinot.spi.data.{FieldSpec, Schema}
import org.apache.pinot.spi.data.Schema.SchemaBuilder
import org.apache.spark.sql.types._

import scala.collection.JavaConverters._


object SparkToPinotTypeTranslator {
  def translate(sparkSchema: StructType,
                tableName: String,
                timeColumn: String,
                timeFormat: String,
                timeGranularity: String): Schema = {
    val schemaBuilder = new SchemaBuilder
    schemaBuilder.setSchemaName(tableName)
    for (field <- sparkSchema.fields) {
      val fieldName = field.name
      val sparkType = field.dataType
      val pinotType = translateType(sparkType)

      if (pinotType != null) {
        (fieldName, sparkType) match {
          case (`timeColumn`, _) =>
            schemaBuilder.addDateTime(fieldName, pinotType, timeFormat, timeGranularity);
          case (_, _: ArrayType) =>
            schemaBuilder.addMultiValueDimension(fieldName, pinotType)
          case _ =>
            schemaBuilder.addSingleValueDimension(fieldName, pinotType)
        }
      }
      else throw new UnsupportedOperationException("Unsupported data type: " + sparkType)
    }

    schemaBuilder.build
  }

  /**
   * Columns that already exist in the Pinot table and cannot store this DataFrame.
   * A missing table column is left alone so a new table can be created from the DataFrame.
   */
  def findIncompatibleColumns(sparkSchema: StructType,
                              tableSchema: Schema,
                              tableName: String,
                              timeColumn: String,
                              timeFormat: String,
                              timeGranularity: String): Seq[String] = {
    val generated = translate(sparkSchema, tableName, timeColumn, timeFormat, timeGranularity)
    generated.getColumnNames.asScala.flatMap { name =>
      val existing = tableSchema.getFieldSpecFor(name)
      if (existing == null) {
        None
      } else {
        val written = generated.getFieldSpecFor(name)
        val typeMismatch = existing.getDataType != written.getDataType
        val cardinalityMismatch = existing.isSingleValueField != written.isSingleValueField
        if (typeMismatch || cardinalityMismatch) {
          Some("Column '" + name + "' is " + describe(existing) + " in Pinot table '" + tableName +
            "' but the DataFrame writes " + describe(written))
        } else {
          None
        }
      }
    }.toSeq
  }

  private def describe(fieldSpec: FieldSpec): String = {
    val cardinality = if (fieldSpec.isSingleValueField) "single-value" else "multi-value"
    cardinality + " " + fieldSpec.getDataType
  }

  private def translateType(sparkType: DataType): FieldSpec.DataType = sparkType match {
    case _: StringType => FieldSpec.DataType.STRING
    case _: IntegerType | _: ByteType | _: ShortType => FieldSpec.DataType.INT
    case _: LongType => FieldSpec.DataType.LONG
    case _: FloatType => FieldSpec.DataType.FLOAT
    case _: DoubleType => FieldSpec.DataType.DOUBLE
    case _: DecimalType => FieldSpec.DataType.BIG_DECIMAL
    case _: BooleanType => FieldSpec.DataType.BOOLEAN
    case _: BinaryType => FieldSpec.DataType.BYTES
    case _: TimestampType => FieldSpec.DataType.LONG
    case _: DateType => FieldSpec.DataType.INT
    case ArrayType(elementType, _) => translateType(elementType)
    case _ =>
      null
  }
}
