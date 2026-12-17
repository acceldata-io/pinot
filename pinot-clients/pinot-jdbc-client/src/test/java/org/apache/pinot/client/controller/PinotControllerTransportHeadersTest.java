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
package org.apache.pinot.client.controller;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.apache.pinot.client.utils.ConnectionUtils;
import org.apache.pinot.client.utils.DriverUtils;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;


/// The JDBC controller transport (broker discovery, metadata) obtains its headers again for every request, so a
/// supplier of fresh OAuth 2.0 tokens keeps a long-lived connection working.
public class PinotControllerTransportHeadersTest {
  private HttpServer _server;
  private final List<String> _authorizations = new CopyOnWriteArrayList<>();

  @BeforeClass
  public void start()
      throws IOException {
    _server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    _server.createContext("/", exchange -> {
      // Every Authorization header of the request, so that a duplicate shows up
      List<String> authorization = exchange.getRequestHeaders().get("Authorization");
      _authorizations.add(authorization == null ? "null" : String.join(" | ", authorization));
      byte[] body = "{\"tables\":[]}".getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    });
    _server.start();
  }

  @AfterClass
  public void stop() {
    _server.stop(0);
  }

  @BeforeMethod
  public void reset() {
    _authorizations.clear();
  }

  /// Supplies a fresh token, as a JDBC `headersSupplier` class would.
  public static class TokenSupplier implements Supplier<Map<String, String>> {
    @Override
    public Map<String, String> get() {
      return Map.of("Authorization", "Bearer fresh");
    }
  }

  /// The driver passes the fixed headers (`headers.<name>`, user / password) and the `headersSupplier` headers to the
  /// transport; header names are case-insensitive, so the supplied `Authorization` replaces a fixed `authorization`
  /// instead of being sent as a second Authorization header.
  @Test
  public void testSuppliedHeaderReplacesFixedHeaderOfAnyCase()
      throws Exception {
    Properties info = new Properties();
    info.setProperty("headers.authorization", "Basic YWRtaW46YWRtaW4=");
    info.setProperty(ConnectionUtils.HEADERS_SUPPLIER, TokenSupplier.class.getName());
    PinotControllerTransportFactory factory = new PinotControllerTransportFactory();
    factory.setHeaders(ConnectionUtils.getHeadersFromProperties(info));
    factory.setHeadersSupplier(ConnectionUtils.getHeadersSupplierFromProperties(info));
    PinotControllerTransport transport = factory.buildTransport();
    transport.getAllTables("127.0.0.1:" + _server.getAddress().getPort());
    transport.close();
    assertEquals(_authorizations, List.of("Bearer fresh"));
  }

  /// An explicit `headers.authorization` (any case) wins over `user` / `password` and is sent once, not next to a
  /// Basic header built from them; an `Authorization` property replaces it, again as the only Authorization header.
  @Test
  public void testExplicitAuthorizationHeaderOfAnyCaseWinsOverUserAndPassword()
      throws Exception {
    Properties info = new Properties();
    info.setProperty("headers.authorization", "Bearer explicit");
    info.setProperty(DriverUtils.USER_PROPERTY, "admin");
    info.setProperty(DriverUtils.PASSWORD_PROPERTY, "secret");
    assertEquals(sendWithDriverHeaders(info), List.of("Bearer explicit"));

    info.setProperty("AUTHORIZATION", "Bearer property");
    assertEquals(sendWithDriverHeaders(info), List.of("Bearer property"));

    Properties userOnly = new Properties();
    userOnly.setProperty(DriverUtils.USER_PROPERTY, "admin");
    userOnly.setProperty(DriverUtils.PASSWORD_PROPERTY, "secret");
    assertEquals(sendWithDriverHeaders(userOnly), List.of("Basic YWRtaW46c2VjcmV0"));
  }

  /// The headers the driver builds from the connection properties, sent with one controller request.
  private List<String> sendWithDriverHeaders(Properties info)
      throws Exception {
    _authorizations.clear();
    Map<String, String> headers = ConnectionUtils.getHeadersFromProperties(info);
    DriverUtils.handleAuth(info, headers);
    PinotControllerTransportFactory factory = new PinotControllerTransportFactory();
    factory.setHeaders(headers);
    PinotControllerTransport transport = factory.buildTransport();
    transport.getAllTables("127.0.0.1:" + _server.getAddress().getPort());
    transport.close();
    return List.copyOf(_authorizations);
  }

  @Test
  public void testHeadersSupplierIsCalledForEveryRequest()
      throws Exception {
    AtomicInteger tokens = new AtomicInteger();
    PinotControllerTransportFactory factory = new PinotControllerTransportFactory();
    factory.setHeaders(Map.of("Authorization", "Bearer fixed"));
    factory.setHeadersSupplier(() -> Map.of("Authorization", "Bearer tok-" + tokens.incrementAndGet()));
    PinotControllerTransport transport = factory.buildTransport();
    String controller = "127.0.0.1:" + _server.getAddress().getPort();
    transport.getAllTables(controller);
    transport.getAllTables(controller);
    transport.close();
    assertEquals(_authorizations, List.of("Bearer tok-1", "Bearer tok-2"));
  }
}
