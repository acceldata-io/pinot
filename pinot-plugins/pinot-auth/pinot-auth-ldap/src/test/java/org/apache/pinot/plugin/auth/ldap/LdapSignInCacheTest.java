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
package org.apache.pinot.plugin.auth.ldap;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntFunction;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.apache.pinot.plugin.auth.ldap.EmbeddedLdap.BASE;
import static org.apache.pinot.plugin.auth.ldap.EmbeddedLdap.basic;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// Sign-in caching, failure cache and throttle of [LdapAuthenticator] ([LdapSignInCache]): fewer directory calls,
/// service accounts riding through outages, and no account lockout under client retry loops.
public class LdapSignInCacheTest {
  private static final String ALICE_DN = "uid=alice,ou=people," + BASE;
  private static final String SVC_DN = "uid=svc-pinot,ou=people," + BASE;

  private EmbeddedLdap _ldap;
  private final AtomicLong _now = new AtomicLong(1_800_000_000_000L);
  private final Clock _clock = new Clock() {
    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return Instant.ofEpochMilli(_now.get());
    }
  };

  @BeforeMethod
  public void startServer()
      throws Exception {
    _ldap = new EmbeddedLdap(
        "dn: " + ALICE_DN, "objectClass: inetOrgPerson", "uid: alice", "cn: Alice", "sn: A", "userPassword: alice-pw",
        "",
        "dn: " + SVC_DN, "objectClass: inetOrgPerson", "uid: svc-pinot", "cn: svc", "sn: s", "userPassword: svc-pw");
  }

  @AfterMethod
  public void stopServer() {
    _ldap.close();
  }

  private LdapAuthenticator authenticator(String... settings) {
    Map<String, Object> config = _ldap.ldaps();
    config.put("service.users", "svc-pinot");
    for (int i = 0; i < settings.length; i += 2) {
      config.put(settings[i], settings[i + 1]);
    }
    LdapAuthenticator authenticator = new LdapAuthenticator();
    authenticator.init(new PinotConfiguration(config), EmbeddedLdap.SECRETS, _clock);
    return authenticator;
  }

  private void advance(long seconds) {
    _now.addAndGet(seconds * 1000);
  }

  private static void refused(LdapAuthenticator authenticator, String user, String password) {
    expectThrows(AuthenticationException.class, () -> authenticator.authenticate(basic(user, password)));
  }

  @Test
  public void testSuccessCacheTtls() {
    LdapAuthenticator authenticator = authenticator();
    authenticator.authenticate(basic("alice", "alice-pw"));
    authenticator.authenticate(basic("ALICE", "alice-pw"));
    assertEquals(_ldap.binds(ALICE_DN), 1);
    advance(299);
    authenticator.authenticate(basic("alice", "alice-pw"));
    assertEquals(_ldap.binds(ALICE_DN), 1);
    advance(2);
    authenticator.authenticate(basic("alice", "alice-pw"));
    assertEquals(_ldap.binds(ALICE_DN), 2);
    // Service accounts: 1 hour by default
    assertTrue(authenticator.authenticate(basic("svc-pinot", "svc-pw")).isServiceAccount());
    advance(3500);
    authenticator.authenticate(basic("svc-pinot", "svc-pw"));
    assertEquals(_ldap.binds(SVC_DN), 1);
    advance(101);
    authenticator.authenticate(basic("svc-pinot", "svc-pw"));
    assertEquals(_ldap.binds(SVC_DN), 2);
    // Another password is never answered from the cache
    refused(authenticator, "alice", "not-alice-pw");
    assertEquals(_ldap.binds(ALICE_DN), 3);
  }

  @Test
  public void testServiceAccountRidesThroughADirectoryOutage() {
    LdapAuthenticator authenticator = authenticator();
    authenticator.authenticate(basic("svc-pinot", "svc-pw"));
    authenticator.authenticate(basic("alice", "alice-pw"));
    _ldap.close();
    advance(600);
    // Within its hour the service account keeps signing in; alice's 5 minutes are over and she is refused
    assertEquals(authenticator.authenticate(basic("svc-pinot", "svc-pw")).getUser(), "svc-pinot");
    AuthenticationException e = expectThrows(AuthenticationException.class,
        () -> authenticator.authenticate(basic("alice", "alice-pw")));
    assertEquals(e.getMessage(), "Directory unavailable");
  }

  @Test
  public void testRepeatedWrongPasswordDoesNotReachTheDirectory() {
    LdapAuthenticator authenticator = authenticator();
    for (int i = 0; i < 20; i++) {
      refused(authenticator, "alice", "wrong");
    }
    assertEquals(_ldap.binds(ALICE_DN), 1);
    // After the failure cache period the directory is asked again
    advance(31);
    refused(authenticator, "alice", "wrong");
    assertEquals(_ldap.binds(ALICE_DN), 2);
    // The right password is not affected by the failure cache
    assertEquals(authenticator.authenticate(basic("alice", "alice-pw")).getUser(), "alice");
  }

  @Test
  public void testThrottleKeepsTheAccountBelowTheLockoutThreshold() {
    // The directory locks an account after 3 wrong passwords, as an Active Directory policy would
    _ldap._lockoutThreshold = 3;
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "2");
    // A client cycling through stale passwords
    for (int i = 0; i < 30; i++) {
      refused(authenticator, "alice", "stale-" + (i % 4));
    }
    assertEquals(_ldap.binds(ALICE_DN), 2);
    assertFalse(_ldap.locked(ALICE_DN));
    // Throttled: refused without a bind, also with the right password, until the window has passed
    refused(authenticator, "alice", "alice-pw");
    assertEquals(_ldap.binds(ALICE_DN), 2);
    advance(61);
    assertEquals(authenticator.authenticate(basic("alice", "alice-pw")).getUser(), "alice");
    assertFalse(_ldap.locked(ALICE_DN));
  }

  @Test
  public void testWithoutTheThrottleTheDirectoryLocksTheAccount() {
    // The same retry loop with a throttle above the directory's threshold: the account is locked
    _ldap._lockoutThreshold = 3;
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "50", "failure.cache.seconds", "0");
    for (int i = 0; i < 30; i++) {
      refused(authenticator, "alice", "stale-" + (i % 4));
    }
    assertTrue(_ldap.locked(ALICE_DN));
    refused(authenticator, "alice", "alice-pw");
  }

  @Test
  public void testWrongPasswordsOfOthersDoNotLockOutTheRightPassword() {
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "2");
    assertEquals(authenticator.authenticate(basic("alice", "alice-pw")).getUser(), "alice");
    // Someone else sends wrong passwords for alice until she is throttled
    for (int i = 0; i < 10; i++) {
      refused(authenticator, "alice", "guess-" + i);
    }
    assertEquals(_ldap.binds(ALICE_DN), 3);
    // Her own password, which the directory accepted, still signs her in (from the cache)
    assertEquals(authenticator.authenticate(basic("alice", "alice-pw")).getUser(), "alice");
    assertEquals(_ldap.binds(ALICE_DN), 3);
    // After the cache's time to live, while the guessing goes on, it is checked by the directory, not throttled
    advance(301);
    for (int i = 0; i < 10; i++) {
      refused(authenticator, "alice", "more-guesses-" + i);
    }
    assertEquals(_ldap.binds(ALICE_DN), 5);
    assertEquals(authenticator.authenticate(basic("alice", "alice-pw")).getUser(), "alice");
    assertEquals(_ldap.binds(ALICE_DN), 6);
    // A password never accepted is still throttled
    for (int i = 0; i < 10; i++) {
      refused(authenticator, "alice", "late-guess-" + i);
    }
    assertEquals(_ldap.binds(ALICE_DN), 8);
  }

  @Test
  public void testServiceAccountKeepsSigningInWhileOthersSendWrongPasswords() {
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "2");
    assertTrue(authenticator.authenticate(basic("svc-pinot", "svc-pw")).isServiceAccount());
    // Wrong passwords for the service account, as anyone able to reach Pinot could send: throttled like any user, so
    // the directory sees no more than failure.max.attempts of them within the window
    for (int i = 0; i < 10; i++) {
      refused(authenticator, "svc-pinot", "guess-" + i);
    }
    assertEquals(_ldap.binds(SVC_DN), 1 + 2);
    // Pinot's sign-in with the right password is not refused (from the cache)
    assertTrue(authenticator.authenticate(basic("svc-pinot", "svc-pw")).isServiceAccount());
    assertTrue(authenticator.authenticate(basic("SVC-PINOT", "svc-pw")).isServiceAccount());
    assertEquals(_ldap.binds(SVC_DN), 3);
    // After the service cache time (1 hour), while the guessing goes on: the guesses are throttled again, the right
    // password is checked by the directory and accepted
    advance(3601);
    for (int i = 0; i < 10; i++) {
      refused(authenticator, "svc-pinot", "more-guesses-" + i);
    }
    assertEquals(_ldap.binds(SVC_DN), 3 + 2);
    assertTrue(authenticator.authenticate(basic("svc-pinot", "svc-pw")).isServiceAccount());
    assertEquals(_ldap.binds(SVC_DN), 6);
  }

  @Test
  public void testParallelSignInsWithTheSameWrongPasswordMakeOneBind()
      throws Exception {
    LdapAuthenticator authenticator = authenticator();
    _ldap._bindDelayMs = 300;
    // A client retrying a stale password with 10 parallel requests: the directory sees one wrong password
    List<String> answers = parallel(10, i -> authenticator.authenticate(basic("alice", "stale")));
    assertEquals(_ldap.binds(ALICE_DN), 1);
    for (String answer : answers) {
      assertEquals(answer, "Invalid user name or password");
    }
    // The same with the right password: one bind, all signed in
    answers = parallel(10, i -> authenticator.authenticate(basic("alice", "alice-pw")));
    assertEquals(_ldap.binds(ALICE_DN), 2);
    for (String answer : answers) {
      assertEquals(answer, "alice");
    }
  }

  @Test
  public void testParallelWrongPasswordsStayWithinTheThrottle()
      throws Exception {
    _ldap._lockoutThreshold = 3;
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "2");
    _ldap._bindDelayMs = 300;
    // 10 different stale passwords at the same time: no more binds than the throttle allows
    List<String> answers = parallel(10, i -> authenticator.authenticate(basic("alice", "stale-" + i)));
    assertTrue(_ldap.binds(ALICE_DN) <= 2, "binds: " + _ldap.binds(ALICE_DN));
    assertFalse(_ldap.locked(ALICE_DN));
    for (String answer : answers) {
      assertEquals(answer, "Invalid user name or password");
    }
  }

  /// Runs the sign-ins at the same time; the user name of each, or the message it was refused with.
  private static List<String> parallel(int count, IntFunction<PinotPrincipal> signIn)
      throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(count);
    try {
      CountDownLatch start = new CountDownLatch(1);
      List<Future<String>> futures = new ArrayList<>();
      for (int i = 0; i < count; i++) {
        int n = i;
        futures.add(pool.submit(() -> {
          start.await();
          try {
            return signIn.apply(n).getUser();
          } catch (AuthenticationException e) {
            return e.getMessage();
          }
        }));
      }
      start.countDown();
      List<String> answers = new ArrayList<>();
      for (Future<String> future : futures) {
        answers.add(future.get(60, TimeUnit.SECONDS));
      }
      return answers;
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  public void testEmptyPasswordAndInvalidSettings() {
    LdapAuthenticator authenticator = authenticator();
    refused(authenticator, "alice", "");
    assertEquals(_ldap.binds(ALICE_DN), 0);
    expectThrows(IllegalArgumentException.class, () -> authenticator("failure.max.attempts", "0"));
  }

  @Test
  public void testUserNamesCannotForgeLogLines() {
    LdapAuthenticator authenticator = authenticator();
    try (LogCapture log = new LogCapture(LdapAuthenticator.class)) {
      // A user name with CR/LF, as a client can put into a Basic header, would otherwise start a forged log line
      refused(authenticator, "mallory\r\nINFO LDAP sign-in of 'admin' accepted", "x");
      assertEquals(log._lines.size(), 1, log._lines.toString());
      String line = log._lines.get(0);
      assertFalse(line.contains("\r") || line.contains("\n"), line);
      assertTrue(line.contains("'mallory\\u000d\\u000aINFO LDAP sign-in of 'admin' accepted'"), line);
    }
    assertEquals(LdapEscaping.forLog("alice"), "alice");
    // Tab, NUL, DEL, a C1 control, the line separator and a backslash are escaped; other non-ASCII text is kept
    String text = "a\tb" + (char) 0 + "c" + (char) 0x7f + "d" + (char) 0x85 + "e" + (char) 0x2028
        + "f\\g" + (char) 0xe9;
    assertEquals(LdapEscaping.forLog(text), "a\\u0009b\\u0000c\\u007fd\\u0085e\\u2028f\\\\g" + (char) 0xe9);
  }

  @Test
  public void testLongUserNamesAreCutInTheLog() {
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "1");
    String huge = "a".repeat(10_000);
    try (LogCapture log = new LogCapture(LdapAuthenticator.class)) {
      // Refused by the directory, then throttled: both log lines carry the cut name, not 10,000 characters
      refused(authenticator, huge, "x");
      refused(authenticator, huge, "y");
      assertEquals(log._lines.size(), 2, log._lines.toString());
      for (String line : log._lines) {
        assertTrue(line.contains("'" + "a".repeat(128) + "...(10000 chars)'"), line);
        assertTrue(line.length() < 400, line);
      }
    }
    // Short names are logged as they are (escaped), up to the limit
    String limit = "b".repeat(LdapEscaping.MAX_LOGGED_USER_NAME);
    assertEquals(LdapEscaping.userForLog(limit), limit);
    assertEquals(LdapEscaping.userForLog("alice"), "alice");
    assertEquals(LdapEscaping.userForLog(null), "null");
    // The limit counts the escaped form, and the cut never splits an escape or a surrogate pair
    String prefix = "c".repeat(LdapEscaping.MAX_LOGGED_USER_NAME - 1);
    assertEquals(LdapEscaping.userForLog(prefix + "\n"), prefix + "...(128 chars)");
    assertEquals(LdapEscaping.userForLog(prefix + "\r\n"), prefix + "...(129 chars)");
    assertEquals(LdapEscaping.userForLog(prefix + "\uD83D\uDE00"), prefix + "...(129 chars)");
    String fits = "c".repeat(LdapEscaping.MAX_LOGGED_USER_NAME - 6);
    assertEquals(LdapEscaping.userForLog(fits + "\r" + "dd"), fits + "\\u000d...(125 chars)");
  }

  @Test
  public void testThrottledUserIsLoggedOncePerWindow() {
    LdapAuthenticator authenticator = authenticator("failure.max.attempts", "2");
    try (LogCapture log = new LogCapture(LdapAuthenticator.class)) {
      for (int i = 0; i < 12; i++) {
        refused(authenticator, "alice", "guess-" + i);
      }
      // 2 wrong passwords checked by the directory, then 10 throttled sign-ins: one warning, not ten
      assertEquals(_ldap.binds(ALICE_DN), 2);
      assertEquals(log.count("too many wrong passwords"), 1, log._lines.toString());
      // Another throttled user is logged on its own
      for (int i = 0; i < 4; i++) {
        refused(authenticator, "svc-pinot", "guess-" + i);
      }
      assertEquals(log.count("too many wrong passwords"), 2, log._lines.toString());
      // Still within alice's window: not logged again
      advance(30);
      refused(authenticator, "alice", "guess-again");
      assertEquals(log.count("too many wrong passwords"), 2, log._lines.toString());
      // After the window: throttled again after new wrong passwords, and logged again once
      advance(31);
      for (int i = 0; i < 6; i++) {
        refused(authenticator, "alice", "later-guess-" + i);
      }
      assertEquals(_ldap.binds(ALICE_DN), 4);
      assertEquals(log.count("too many wrong passwords"), 3, log._lines.toString());
    }
  }
}
