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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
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


/// [GuardedHandler]: local handlers run on the caller's thread with the same failure guarantees as guarded ones, the
/// result cache is bounded, and concurrent requests with the same token share one handler call.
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

  /// Blocks every call until released, counts calls; "boom" fails after the release, "slow" never answers in time.
  private static final class Blocking implements OAuthTokenHandler {
    final AtomicInteger _calls = new AtomicInteger();
    final CountDownLatch _entered = new CountDownLatch(1);
    final CountDownLatch _release = new CountDownLatch(1);

    @Override
    public void init(HandlerContext context) {
    }

    @Override
    public TokenIdentity validate(String token) {
      _calls.incrementAndGet();
      _entered.countDown();
      try {
        if (token.equals("slow")) {
          Thread.sleep(10_000);
        }
        _release.await(10, TimeUnit.SECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException("interrupted");
      }
      if (token.equals("boom")) {
        throw new IllegalStateException("provider down");
      }
      return new TokenIdentity("alice", Set.of(), Set.of(), Instant.now().plusSeconds(600), null, Map.of());
    }
  }

  private List<Future<Object>> validateConcurrently(GuardedHandler handler, String token, int requests) {
    ExecutorService clients = Executors.newFixedThreadPool(requests);
    List<Future<Object>> results = new ArrayList<>();
    for (int i = 0; i < requests; i++) {
      results.add(clients.submit(() -> {
        try {
          return handler.validate(token);
        } catch (AuthenticationException e) {
          return e;
        }
      }));
    }
    clients.shutdown();
    return results;
  }

  /// Every request with the same token waits until the first one's call is running, then all requests must still be
  /// unanswered: proves they are parked on the shared call and not calling the handler themselves.
  private static void awaitWaiters(GuardedHandler handler, Blocking blocking)
      throws InterruptedException {
    assertTrue(blocking._entered.await(10, TimeUnit.SECONDS), "handler never called");
    assertEquals(handler.runningCalls(), 1);
    Thread.sleep(200);
  }

  @Test
  public void testConcurrentMissesShareOneCall()
      throws Exception {
    Blocking blocking = new Blocking();
    GuardedHandler handler = new GuardedHandler("shared", blocking, getClass().getClassLoader(), _executor, 5000,
        60_000);
    List<Future<Object>> results = validateConcurrently(handler, "same", 32);
    awaitWaiters(handler, blocking);
    blocking._release.countDown();
    for (Future<Object> result : results) {
      Object identity = result.get(10, TimeUnit.SECONDS);
      assertTrue(identity instanceof TokenIdentity, String.valueOf(identity));
      assertEquals(((TokenIdentity) identity).getUser(), "alice");
    }
    assertEquals(blocking._calls.get(), 1);
    assertEquals(handler.runningCalls(), 0);
    handler.validate("same");
    assertEquals(blocking._calls.get(), 1, "cached after the shared call");
  }

  @Test
  public void testSharedFailureRejectsEveryWaiterAndIsNotCached()
      throws Exception {
    Blocking blocking = new Blocking();
    GuardedHandler handler = new GuardedHandler("failing", blocking, getClass().getClassLoader(), _executor, 5000,
        60_000);
    List<Future<Object>> results = validateConcurrently(handler, "boom", 16);
    awaitWaiters(handler, blocking);
    blocking._release.countDown();
    for (Future<Object> result : results) {
      Object outcome = result.get(10, TimeUnit.SECONDS);
      assertTrue(outcome instanceof AuthenticationException, String.valueOf(outcome));
    }
    assertEquals(blocking._calls.get(), 1);
    assertEquals(handler.runningCalls(), 0);
    expectThrows(AuthenticationException.class, () -> handler.validate("boom"));
    assertEquals(blocking._calls.get(), 2, "a failure is not cached: the next request calls again");
  }

  @Test
  public void testSharedTimeoutRejectsEveryWaiter()
      throws Exception {
    Blocking blocking = new Blocking();
    GuardedHandler handler = new GuardedHandler("timing-out", blocking, getClass().getClassLoader(), _executor, 300,
        60_000);
    List<Future<Object>> results = validateConcurrently(handler, "slow", 16);
    for (Future<Object> result : results) {
      Object outcome = result.get(10, TimeUnit.SECONDS);
      assertTrue(outcome instanceof AuthenticationException, String.valueOf(outcome));
      assertTrue(((AuthenticationException) outcome).getMessage().contains("Identity provider timeout (timing-out)"),
          ((AuthenticationException) outcome).getMessage());
    }
    assertEquals(blocking._calls.get(), 1);
    assertEquals(handler.runningCalls(), 0);
  }

  @Test
  public void testDifferentTokensCallSeparately()
      throws Exception {
    Blocking blocking = new Blocking();
    GuardedHandler handler = new GuardedHandler("separate", blocking, getClass().getClassLoader(), _executor, 5000,
        60_000);
    List<Future<Object>> first = validateConcurrently(handler, "token-a", 4);
    List<Future<Object>> second = validateConcurrently(handler, "token-b", 4);
    assertTrue(blocking._entered.await(10, TimeUnit.SECONDS));
    Thread.sleep(200);
    assertEquals(handler.runningCalls(), 2);
    blocking._release.countDown();
    for (Future<Object> result : first) {
      assertTrue(result.get(10, TimeUnit.SECONDS) instanceof TokenIdentity);
    }
    for (Future<Object> result : second) {
      assertTrue(result.get(10, TimeUnit.SECONDS) instanceof TokenIdentity);
    }
    assertEquals(blocking._calls.get(), 2);
  }

  /// Introspection and http handlers cache by themselves (this cache off): concurrent requests still share one call
  @Test
  public void testRemoteHandlerWithoutThisCacheSharesConcurrentCalls()
      throws Exception {
    Blocking blocking = new Blocking();
    GuardedHandler handler = new GuardedHandler("self-caching", blocking, getClass().getClassLoader(), _executor, 5000,
        0, false);
    List<Future<Object>> results = validateConcurrently(handler, "same", 16);
    awaitWaiters(handler, blocking);
    blocking._release.countDown();
    for (Future<Object> result : results) {
      assertTrue(result.get(10, TimeUnit.SECONDS) instanceof TokenIdentity);
    }
    assertEquals(blocking._calls.get(), 1);
    assertEquals(handler.cachedResults(), 0, "nothing cached here: the handler keeps its own cache");
    handler.validate("same");
    assertEquals(blocking._calls.get(), 2, "the next request after the shared call calls the handler again");
  }
}
