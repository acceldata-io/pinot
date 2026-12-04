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
package org.apache.pinot.connector.spark.common

import com.fasterxml.jackson.core.`type`.TypeReference
import java.net.{URI, URLEncoder}
import org.apache.pinot.connector.spark.common.query.ScanQuery
import org.apache.pinot.spi.config.table.TableType
import org.apache.pinot.spi.data.Schema
import org.apache.pinot.spi.utils.builder.TableNameBuilder

import scala.util.{Failure, Success, Try}

import com.fasterxml.jackson.annotation.JsonIgnoreProperties

/**
 * PinotCusterClient reads metadata from Pinot controller.
 */
private[pinot] object PinotClusterClient extends Logging {
  private val TABLE_SCHEMA_TEMPLATE = "%s://%s/tables/%s/schema"
  private val TABLE_BROKER_INSTANCES_TEMPLATE = "%s://%s/tables/livebrokers?tables=%s"
  private val TIME_BOUNDARY_TEMPLATE = "%s://%s/debug/timeBoundary/%s"
  private val ROUTING_TABLE_TEMPLATE = "%s://%s/debug/routingTable/sql?query=%s"
  private val ROUTING_TABLE_SIMPLE_TEMPLATE = "%s://%s/debug/routingTable/%s"
  private val SEGMENTS_TEMPLATE = "%s://%s/segments/%s?type=%s"
  // Stay under the broker's request-line limit after the URL path and encoding overhead.
  private val MAX_ROUTING_QUERY_LENGTH = 4000
  private val INSTANCES_API_TEMPLATE = "%s://%s/instances/%s"

  def getTableSchema(controllerUrl: String, tableName: String, useHttps: Boolean = false, authHeader: Option[String] = None, authToken: Option[String] = None, proxyEnabled: Boolean = false): Schema = {
    val rawTableName = TableNameBuilder.extractRawTableName(tableName)
    Try {
      val scheme = if (useHttps) "https" else "http"
      // When proxy is enabled, always go through the proxy base (controllerUrl is expected to be the proxy host)
      val targetUrl = controllerUrl
      val uri = new URI(String.format(TABLE_SCHEMA_TEMPLATE, scheme, targetUrl, rawTableName))
      val response = HttpUtils.sendGetRequest(uri, authHeader, authToken)
      Schema.fromString(response)
    } match {
      case Success(response) =>
        logDebug(s"Pinot schema received successfully for table '$rawTableName'")
        response
      case Failure(exception) =>
        exception match {
          case e: HttpStatusCodeException if e.isStatusCodeNotFound =>
            throw PinotException(
              s"Pinot table '$rawTableName' was not found at controller $controllerUrl. Check `table`.", e)
          case e: HttpStatusCodeException =>
            throw PinotException(
              s"Controller $controllerUrl returned HTTP ${e.statusCode} while reading the schema for " +
                s"Pinot table '$rawTableName'", e)
          case _ =>
            throw PinotException(
              s"Failed to reach controller $controllerUrl while reading the schema for Pinot table '$rawTableName'",
              exception)
        }
    }
  }

  /**
   * Get available broker urls(host:port) for given table.
   * This method is used when if broker instances not defined in the datasource options.
   */
  def getBrokerInstances(controllerUrl: String, tableName: String, useHttps: Boolean = false, authHeader: Option[String] = None, authToken: Option[String] = None, proxyEnabled: Boolean = false): List[String] = {
    Try {
      val scheme = if (useHttps) "https" else "http"
      val targetUrl = controllerUrl
      val uri = new URI(String.format(TABLE_BROKER_INSTANCES_TEMPLATE, scheme, targetUrl, tableName))
      val response = HttpUtils.sendGetRequest(uri, authHeader, authToken)

      // Decode the JSON response into a map of table name to list of LiveBrokerInfo objects.
      // Pinot keys this map by the typed name (table_OFFLINE / table_REALTIME) even when the
      // request used the raw table name.
      val typeRef = new TypeReference[Map[String, List[BrokerInstanceInfo]]] {}
      val tableToInstancesMap = decodeTo(response, typeRef)

      val rawTableName = TableNameBuilder.extractRawTableName(tableName)
      val candidateNames = List(
        tableName,
        TableNameBuilder.OFFLINE.tableNameWithType(rawTableName),
        TableNameBuilder.REALTIME.tableNameWithType(rawTableName)
      ).distinct
      val brokerInfos = candidateNames.flatMap { name =>
        tableToInstancesMap.getOrElse(name, List.empty[BrokerInstanceInfo])
      }

      // Map the broker info objects to "host:port" strings
      val brokerUrls = brokerInfos.map { brokerInfo =>
        s"${brokerInfo.host}:${brokerInfo.port}"
      }.distinct

      if (brokerUrls.isEmpty) {
        throw new IllegalStateException(s"Not found broker instance for table '$tableName'")
      }

      brokerUrls
    } match {
      case Success(result) =>
        logDebug(s"Broker instances received successfully for table '$tableName'")
        result
      case Failure(exception) =>
        exception match {
          case e: HttpStatusCodeException if e.isStatusCodeNotFound =>
            throw PinotException(
              s"Pinot table '$tableName' was not found at controller $controllerUrl. Check `table` and `tableType`.",
              e)
          case _ =>
            throw PinotException(
              s"Failed to reach controller $controllerUrl while looking up brokers for Pinot table '$tableName'",
              exception)
        }
    }
  }

  /**
   * Get time boundary info of specified table.
   * This method is used when table is hybrid to ensure that the overlap
   * between realtime and offline segment data is queried exactly once.
   *
   * @return time boundary info if table exist and segments push type is 'append' or None otherwise
   */
  def getTimeBoundaryInfo(brokerUrl: String, tableName: String, useHttps: Boolean = false, authHeader: Option[String] = None, authToken: Option[String] = None, proxyEnabled: Boolean = false): Option[TimeBoundaryInfo] = {
    val rawTableName = TableNameBuilder.extractRawTableName(tableName)
    Try {
      // pinot converts the given table name to the offline table name automatically
      val scheme = if (useHttps) "https" else "http"
      val targetUrl = brokerUrl
      val uri = new URI(String.format(TIME_BOUNDARY_TEMPLATE, scheme, targetUrl, rawTableName))
      val response = HttpUtils.sendGetRequest(uri, authHeader, authToken)
      decodeTo(response, classOf[TimeBoundaryInfo])
    } match {
      case Success(decodedResponse) =>
        logDebug(s"Received time boundary for table $tableName, $decodedResponse")
        Some(decodedResponse)
      case Failure(exception) =>
        exception match {
          case e: HttpStatusCodeException if e.isStatusCodeNotFound =>
            // DO NOT THROW EXCEPTION
            // because, in hybrid table, segment push type of offline table can be 'refresh'
            // therefore, time boundary info can't found for given table
            // also if table name is incorrect, time boundary info can't found too,
            // but this method will not be called if table does not exist in pinot
            logWarning(s"Time boundary not found for table, $tableName")
            None
          case e: Exception =>
            throw PinotException(
              s"An error occurred while getting time boundary info for table '$rawTableName'",
              e
            )
        }
    }
  }

  /**
   * Fetch routing table(s) for given query(s).
   * If given table name already have type suffix, routing table found directly for given table suffix.
   * If not, offline and realtime routing tables will be got.
   *
   * Example output:
   *    - realtime ->
   *          - realtimeServer1 -> (segment1, segment2, segment3)
   *          - realtimeServer2 -> (segment4)
   *    - offline ->
   *          - offlineServer10 -> (segment10, segment20)
   *
   * @return realtime and/or offline routing table(s)
   */
  def getRoutingTable(brokerUrl: String,
                      scanQuery: ScanQuery,
                      useHttps: Boolean = false,
                      authHeader: Option[String] = None,
                      authToken: Option[String] = None,
                      proxyEnabled: Boolean = false,
                      controllerUrl: Option[String] = None): Map[TableType, Map[String, List[String]]] = {
    val routingTables =
      if (scanQuery.isTableOffline) {
        val offlineRoutingTable =
          getRoutingTableForQuery(brokerUrl, scanQuery.offlineSelectQuery, useHttps, authHeader, authToken, proxyEnabled)
        Map(TableType.OFFLINE -> offlineRoutingTable)
      } else if (scanQuery.isTableRealtime) {
        val realtimeRoutingTable =
          getRoutingTableForQuery(brokerUrl, scanQuery.realtimeSelectQuery, useHttps, authHeader, authToken, proxyEnabled)
        Map(TableType.REALTIME -> realtimeRoutingTable)
      } else {
        // hybrid table
        val offlineRoutingTable =
          getRoutingTableForQuery(brokerUrl, scanQuery.offlineSelectQuery, useHttps, authHeader, authToken, proxyEnabled)
        val realtimeRoutingTable =
          getRoutingTableForQuery(brokerUrl, scanQuery.realtimeSelectQuery, useHttps, authHeader, authToken, proxyEnabled)
        Map(
          TableType.OFFLINE -> offlineRoutingTable,
          TableType.REALTIME -> realtimeRoutingTable
        )
      }

    // An empty routing table is an empty read only when that table type has no segments.
    // Servers down, or segments in error, also produce an empty routing table. Treat that as
    // a failure so the job does not succeed with missing rows.
    routingTables.foreach { case (tableType, routing) =>
      if (routing.isEmpty) {
        confirmNoSegments(controllerUrl, scanQuery.rawTableName, tableType, useHttps, authHeader, authToken,
          proxyEnabled)
      }
    }

    routingTables
  }

  /**
   * Empty routing is safe only when the controller lists no segments for this table type.
   */
  private def confirmNoSegments(controllerUrl: Option[String],
                                rawTableName: String,
                                tableType: TableType,
                                useHttps: Boolean,
                                authHeader: Option[String],
                                authToken: Option[String],
                                proxyEnabled: Boolean): Unit = {
    val controller = controllerUrl.filter(_.nonEmpty).getOrElse {
      throw PinotException(
        s"Routing table for $tableType '$rawTableName' is empty and no controller was available " +
          "to confirm the table has no segments")
    }
    val hasSegments = Try {
      val scheme = if (useHttps) "https" else "http"
      val uri = new URI(String.format(SEGMENTS_TEMPLATE, scheme, controller, rawTableName, tableType.toString))
      val response = if (proxyEnabled) {
        HttpUtils.sendGetRequestWithProxyHeaders(uri, authHeader, authToken, "controller", controller)
      } else {
        HttpUtils.sendGetRequest(uri, authHeader, authToken)
      }
      val typeRef = new TypeReference[List[Map[String, List[String]]]] {}
      val decoded = decodeTo(response, typeRef)
      decoded != null && decoded.exists { byType =>
        byType != null && byType.values.exists(segments => segments != null && segments.nonEmpty)
      }
    } match {
      case Success(found) => found
      case Failure(exception) =>
        throw PinotException(
          s"Routing table for $tableType '$rawTableName' is empty and the segment list could not be read",
          exception)
    }
    if (hasSegments) {
      throw PinotException(
        s"Routing table for $tableType '$rawTableName' is empty but the table has segments")
    }
    logInfo(s"No $tableType segments for '$rawTableName'; reading zero rows")
  }

  /**
   * Get host information for a Pinot instance
   *
   * @return InstanceInfo
   */
  def getInstanceInfo(controllerUrl: String, instance: String, useHttps: Boolean = false, authHeader: Option[String] = None, authToken: Option[String] = None, proxyEnabled: Boolean = false): InstanceInfo = {
    Try {
      val scheme = if (useHttps) "https" else "http"
      val targetUrl = controllerUrl
      val uri = new URI(String.format(INSTANCES_API_TEMPLATE, scheme, targetUrl, instance))
      val response = if (proxyEnabled) {
        HttpUtils.sendGetRequestWithProxyHeaders(uri, authHeader, authToken, "controller", controllerUrl)
      } else {
        HttpUtils.sendGetRequest(uri, authHeader, authToken)
      }

      // Use the updated decodeTo function with Jackson
      decodeTo(response, classOf[InstanceInfo])
    } match {
      case Success(decodedResponse) =>
        decodedResponse
      case Failure(exception) =>
        throw PinotException(
          s"Failed to reach controller $controllerUrl while reading instance '$instance'",
          exception
        )
    }
  }

  /**
   * Routing is a GET query parameter. A wide column list makes that URL longer than the broker
   * accepts (~8KB) and the broker returns HTTP 400. Column projection does not change which
   * servers own the segments, so a long SELECT list is replaced with a constant.
   */
  private[pinot] def queryForRouting(sql: String): String = {
    val encodedLength = URLEncoder.encode(sql, "UTF-8").length
    if (encodedLength <= MAX_ROUTING_QUERY_LENGTH) {
      sql
    } else {
      val shortened = sql.replaceFirst("(?is)SELECT\\s+.+?\\s+FROM\\s+", "SELECT 1 FROM ")
      if (shortened == sql) {
        throw PinotException(
          s"Routing query is $encodedLength encoded bytes and its SELECT list could not be shortened")
      }
      logInfo(s"Shortened routing query from $encodedLength encoded bytes so the broker URL stays under the limit")
      shortened
    }
  }

  private def getRoutingTableForQuery(brokerUrl: String, sql: String, useHttps: Boolean = false, authHeader: Option[String] = None, authToken: Option[String] = None, proxyEnabled: Boolean = false): Map[String, List[String]] = {
    Try {
      val routingSql = queryForRouting(sql)
      val encodedSqlQueryParam = URLEncoder.encode(routingSql, "UTF-8")
      val scheme = if (useHttps) "https" else "http"
      val targetUrl = brokerUrl
      val uri = new URI(String.format(ROUTING_TABLE_TEMPLATE, scheme, targetUrl, encodedSqlQueryParam))
      val response = HttpUtils.sendGetRequest(uri, authHeader, authToken)

      decodeTo(response, classOf[Map[String, List[String]]])
    } match {
      case Success(decodedResponse) =>
        logDebug(s"Received routing table for query $sql, $decodedResponse")
        decodedResponse
      case Failure(exception) =>
        exception match {
          case e: HttpStatusCodeException if e.isStatusCodeNotFound =>
            // Fallback for older brokers without SQL-based routing debug endpoint
            val scheme = if (useHttps) "https" else "http"
            val targetUrl = brokerUrl
            // Best-effort extract table name after FROM
            val tableFromSql =
              sql.split("(?i)\\s+from\\s+").lift(1).map(_.trim.split("\\s+")(0)).getOrElse("")
            if (tableFromSql.isEmpty) {
              throw PinotException(s"Failed to parse table name from SQL for routing fallback: '$sql'", e)
            }
            val fallbackUri = new URI(String.format(ROUTING_TABLE_SIMPLE_TEMPLATE, scheme, targetUrl, tableFromSql))
            try {
              val fallbackResponse = HttpUtils.sendGetRequest(fallbackUri, authHeader, authToken)
              // The caller checks the controller segment list before treating an empty map as no data.
              decodeTo(fallbackResponse, classOf[Map[String, List[String]]])
            } catch {
              case fallback: HttpStatusCodeException if fallback.isStatusCodeNotFound =>
                throw PinotException(
                  s"Broker $brokerUrl returned HTTP 404 for table '$tableFromSql'. Check `table` and `tableType`.",
                  fallback)
              case other: Exception =>
                throw PinotException(
                  s"Failed to reach broker $brokerUrl while reading the routing table for '$tableFromSql'",
                  other)
            }
          case _ =>
            throw PinotException(
              s"Failed to reach broker $brokerUrl while reading the routing table for query '$sql'",
              exception
            )
        }
    }
  }
}

private[pinot] case class TimeBoundaryInfo(timeColumn: String, timeValue: String) {

  def getOfflinePredicate: String = s""""$timeColumn" < $timeValue"""

  def getRealtimePredicate: String = s""""$timeColumn" >= $timeValue"""
}

@JsonIgnoreProperties(ignoreUnknown = true)
private[pinot] case class BrokerInstanceInfo(host: String,
                                             port: Int,
                                             instanceName: String)

@JsonIgnoreProperties(ignoreUnknown = true)
private[pinot] case class InstanceInfo(instanceName: String,
                                       hostName: String,
                                       port: String,
                                       grpcPort: Int)
