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
package org.apache.pinot.plugin.auth.oauth2;

import com.sun.management.UnixOperatingSystemMXBean;
import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.net.ssl.SSLContext;
import org.apache.commons.io.FileUtils;
import org.apache.pinot.common.auth.AuthConfig;
import org.apache.pinot.plugin.auth.oauth2.testhandlers.ScriptedTokenSource;
import org.apache.pinot.plugin.auth.spi.OAuthTokenSource;
import org.testng.SkipException;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNotSame;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;
import static org.testng.Assert.fail;


/// Resources of outbound token sources: class loaders of `java` sources and HTTP clients are released, shared token
/// sources are closed once no provider uses them, and provider answers are capped while they are read.
public class TokenSourceResourcesTest {
  private static final String SOURCE_CLASS = ScriptedTokenSource.class.getName();
  private static final String SOURCE_RESOURCE = SOURCE_CLASS.replace('.', '/') + ".class";
  private static final int BIG_ANSWER_CHUNKS = 1024;
  private static final int CHUNK_BYTES = 64 * 1024;

  private File _jarDir;
  private HttpServer _server;
  private String _base;
  private final AtomicInteger _issued = new AtomicInteger();
  private final AtomicLong _bigWritten = new AtomicLong();
  private volatile CountDownLatch _bigDone;

  @BeforeClass
  public void setUp()
      throws Exception {
    // The testhandlers package as a token source jar, as a deployment would install it
    _jarDir = Files.createTempDirectory("pinot-token-source").toFile();
    File packageDir = new File(ScriptedTokenSource.class.getResource("ScriptedTokenSource.class").toURI())
        .getParentFile();
    try (JarOutputStream jar = new JarOutputStream(new FileOutputStream(new File(_jarDir, "token-source.jar")))) {
      for (File cls : packageDir.listFiles((d, n) -> n.endsWith(".class"))) {
        jar.putNextEntry(new JarEntry("org/apache/pinot/plugin/auth/oauth2/testhandlers/" + cls.getName()));
        jar.write(Files.readAllBytes(cls.toPath()));
        jar.closeEntry();
      }
    }
    _server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    _server.setExecutor(Executors.newCachedThreadPool());
    _base = "http://127.0.0.1:" + _server.getAddress().getPort();
    _server.createContext("/token", exchange -> {
      exchange.getRequestBody().readAllBytes();
      byte[] bytes = ("{\"access_token\":\"tok-" + _issued.incrementAndGet() + "\",\"expires_in\":300}")
          .getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, bytes.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    });
    // A 64 MB answer, streamed without a length, until the client goes away
    _server.createContext("/big", exchange -> {
      try {
        exchange.sendResponseHeaders(200, 0);
        byte[] chunk = new byte[CHUNK_BYTES];
        try (OutputStream out = exchange.getResponseBody()) {
          for (int i = 0; i < BIG_ANSWER_CHUNKS; i++) {
            out.write(chunk);
            out.flush();
            _bigWritten.addAndGet(chunk.length);
          }
        }
      } catch (IOException e) {
        // The client dropped the connection
      } finally {
        exchange.close();
        _bigDone.countDown();
      }
    });
    _server.start();
  }

  @AfterClass
  public void tearDown() {
    _server.stop(0);
    FileUtils.deleteQuietly(_jarDir);
  }

  @BeforeMethod
  public void reset() {
    OAuthAuthProvider.clearSharedSources();
    OAuthAuthProvider._releaseDelayMs = 0;
    _issued.set(0);
  }

  @AfterMethod
  public void restore() {
    OAuthAuthProvider._releaseDelayMs = OAuthAuthProvider.RELEASE_DELAY_MS;
    OAuthAuthProvider.clearSharedSources();
  }

  private Map<String, String> javaSource(String token) {
    Map<String, String> settings = new HashMap<>();
    settings.put("source", "java");
    settings.put("class", SOURCE_CLASS);
    settings.put("jar.dir", _jarDir.getAbsolutePath());
    settings.put("token", token);
    return settings;
  }

  private Map<String, String> clientCredentials(String secret) {
    Map<String, String> settings = new HashMap<>();
    settings.put("source", "client_credentials");
    settings.put("token.url", _base + "/token");
    settings.put("client.id", "pinot-service");
    settings.put("client.secret", secret);
    settings.put("allow.insecure", "true");
    return settings;
  }

  /// Closing a `java` token source closes the class loader of its jars.
  @Test
  public void testJavaSourceClosesItsClassLoader() {
    OAuthTokenSource source = OAuthAuthProvider.newTokenSource(javaSource("t1"));
    assertTrue(source instanceof OAuthAuthProvider.IsolatedTokenSource, source.getClass().getName());
    HandlerClassLoader classLoader = ((OAuthAuthProvider.IsolatedTokenSource) source).getClassLoader();
    assertEquals(source.fetch().getToken(), "t1");
    assertNotNull(classLoader.getResource(SOURCE_RESOURCE));
    source.close();
    // A closed URLClassLoader no longer finds anything in its jars
    assertNull(classLoader.getResource(SOURCE_RESOURCE));
  }

  /// Ranger Admin calls ServiceTokens once per Test Connection or lookup: repeated calls must not leave class loaders
  /// (open jar files) or HTTP clients (selector threads and their file descriptors) behind.
  @Test
  public void testServiceTokensReleaseResources() {
    OperatingSystemMXBean os = ManagementFactory.getOperatingSystemMXBean();
    if (!(os instanceof UnixOperatingSystemMXBean)) {
      throw new SkipException("Open file descriptors are only counted on Unix");
    }
    UnixOperatingSystemMXBean unix = (UnixOperatingSystemMXBean) os;
    // Warm up: classes loaded, shared HTTP client created
    assertEquals(ServiceTokens.fetch(javaSource("warm")), "warm");
    assertTrue(ServiceTokens.fetch(clientCredentials("s3cret")).startsWith("tok-"));
    long before = unix.getOpenFileDescriptorCount();
    int calls = 40;
    for (int i = 0; i < calls; i++) {
      assertEquals(ServiceTokens.fetch(javaSource("t" + i)), "t" + i);
      assertTrue(ServiceTokens.fetch(clientCredentials("s3cret")).startsWith("tok-"));
    }
    long grown = unix.getOpenFileDescriptorCount() - before;
    assertTrue(grown < calls / 2, "open file descriptors grew by " + grown + " over " + calls + " calls");
  }

  /// Token sources without their own TLS context share one HTTP client per timeout; one with its own TLS context
  /// (mutual TLS) has its own.
  @Test
  public void testHttpClientsShared()
      throws Exception {
    assertSame(new ProviderHttp(4321, 1000).getClient(), new ProviderHttp(4321, 2000).getClient());
    assertNotSame(new ProviderHttp(4321, 1000).getClient(), new ProviderHttp(4322, 1000).getClient());
    ProviderHttp mutualTls = new ProviderHttp(4321, 1000, SSLContext.getDefault());
    assertNotSame(mutualTls.getClient(), new ProviderHttp(4321, 1000).getClient());
    mutualTls.close();
  }

  /// The size cap is enforced while the answer is read: the transfer stops soon after the cap instead of reading the
  /// whole answer into memory first.
  @Test
  public void testSizeCapEnforcedWhileReading()
      throws Exception {
    _bigWritten.set(0);
    _bigDone = new CountDownLatch(1);
    ProviderHttp http = new ProviderHttp(20_000, ProviderHttp.DEFAULT_MAX_RESPONSE_BYTES);
    IOException e = expectThrows(IOException.class, () -> http.get(_base + "/big", Collections.emptyMap()));
    assertTrue(e.getMessage().contains("exceeds " + ProviderHttp.DEFAULT_MAX_RESPONSE_BYTES + " bytes"),
        e.getMessage());
    assertTrue(_bigDone.await(30, TimeUnit.SECONDS), "the server never saw the client go away");
    long total = (long) BIG_ANSWER_CHUNKS * CHUNK_BYTES;
    assertTrue(_bigWritten.get() < total / 4,
        "the client read " + _bigWritten.get() + " of " + total + " bytes before refusing the answer");
    // Answers within the cap still work
    assertTrue(http.get(_base + "/token", Collections.emptyMap()).isOk());
  }

  /// A shared token source is closed once the last provider with its settings is gone, e.g. after the secret was
  /// rotated; the provider with the new settings keeps working.
  @Test
  public void testUnusedSharedSourceIsClosed() {
    Map<String, String> before = clientCredentials("old-secret");
    assertTrue(tokenOfNewProvider(before).startsWith("tok-"));
    Map<String, String> after = clientCredentials("new-secret");
    OAuthAuthProvider current = provider(after);
    assertTrue(current.getTaskToken().startsWith("Bearer tok-"));
    awaitWithGc(() -> !OAuthAuthProvider.hasSharedSource(before), "the superseded token source was never closed");
    assertTrue(OAuthAuthProvider.hasSharedSource(after));
    assertTrue(current.getTaskToken().startsWith("Bearer tok-"));
  }

  /// A source still used by a provider with the same settings stays shared and keeps its token when another provider
  /// with those settings is gone.
  @Test
  public void testSourceInUseIsKept()
      throws InterruptedException {
    Map<String, String> settings = clientCredentials("s3cret");
    OAuthAuthProvider kept = provider(settings);
    String token = kept.getTaskToken();
    assertTrue(tokenOfNewProvider(settings).startsWith("tok-"));
    for (int i = 0; i < 10; i++) {
      System.gc();
      Thread.sleep(50);
    }
    assertTrue(OAuthAuthProvider.hasSharedSource(settings));
    assertEquals(kept.getTaskToken(), token);
    assertEquals(_issued.get(), 1);
  }

  private static OAuthAuthProvider provider(Map<String, String> settings) {
    Map<String, Object> properties = new HashMap<>(settings);
    properties.put(AuthConfig.PROVIDER_CLASS, OAuthAuthProvider.class.getName());
    return new OAuthAuthProvider(new AuthConfig(properties));
  }

  /// The token of a provider that is not referenced once this method returns.
  private static String tokenOfNewProvider(Map<String, String> settings) {
    return provider(settings).getTaskToken().substring("Bearer ".length());
  }

  private static void awaitWithGc(BooleanSupplier condition, String message) {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
    while (!condition.getAsBoolean()) {
      if (System.nanoTime() > deadline) {
        fail(message);
      }
      System.gc();
      try {
        Thread.sleep(50);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        fail(message);
      }
    }
  }
}
