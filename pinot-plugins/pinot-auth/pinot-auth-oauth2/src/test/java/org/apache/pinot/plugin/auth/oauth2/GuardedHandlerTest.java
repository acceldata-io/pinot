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

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.HandlerContext;
import org.apache.pinot.plugin.auth.spi.OAuthTokenHandler;
import org.apache.pinot.plugin.auth.spi.TokenIdentity;
import org.testng.annotations.AfterClass;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotSame;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// [GuardedHandler]: local handlers run on the caller's thread with the same failure guarantees as guarded ones, and
/// the result cache is bounded.
public class GuardedHandlerTest {
  private final ExecutorService _executor = Executors.newCachedThreadPool();

  /// Accepts every token except "boom" (throws), records the calling thread and counts calls.
  private static final class Recording implements OAuthTokenHandler {
    final AtomicReference<Thread> _thread = new AtomicReference<>();
    final AtomicInteger _calls = new AtomicInteger();

    @Override
    public void init(HandlerContext context) {
    }

    @Override
    public TokenIdentity validate(String token) {
      _calls.incrementAndGet();
      _thread.set(Thread.currentThread());
      if (token.equals("boom")) {
        throw new IllegalStateException("handler bug");
      }
      return new TokenIdentity("alice", Set.of(), Set.of(), Instant.now().plusSeconds(600), null, Map.of());
    }
  }

  @AfterClass
  public void tearDown() {
    _executor.shutdownNow();
  }

  @Test
  public void testInlineHandlerRunsOnCallerThread() {
    Recording inline = new Recording();
    new GuardedHandler("local", inline, getClass().getClassLoader(), _executor, 5000, 0, true).validate("t");
    assertSame(inline._thread.get(), Thread.currentThread());

    Recording guarded = new Recording();
    new GuardedHandler("remote", guarded, getClass().getClassLoader(), _executor, 5000, 0, false).validate("t");
    assertNotSame(guarded._thread.get(), Thread.currentThread());
  }

  @Test
  public void testInlineFailureIsARejection() {
    GuardedHandler handler = new GuardedHandler("local", new Recording(), getClass().getClassLoader(), _executor, 5000,
        0, true);
    AuthenticationException e = expectThrows(AuthenticationException.class, () -> handler.validate("boom"));
    assertTrue(e.getMessage().contains("Token handler error (local)"), e.getMessage());
  }

  @Test
  public void testCacheReusesAcceptedResultsAndStaysBounded() {
    Recording recording = new Recording();
    GuardedHandler handler = new GuardedHandler("cached", recording, getClass().getClassLoader(), _executor, 5000,
        60_000, true);
    handler.validate("same");
    handler.validate("same");
    assertEquals(recording._calls.get(), 1);
    for (int i = 0; i < 10_010; i++) {
      handler.validate("token-" + i);
    }
    assertTrue(handler.cachedResults() <= 10_000, "cache size " + handler.cachedResults());
  }
}
