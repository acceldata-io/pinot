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

import java.io.File;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.apache.pinot.plugin.auth.spi.AuthCredential;
import org.apache.pinot.plugin.auth.spi.AuthMethodSelector;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.PinotAuthenticator;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// [LdapAuthenticator] against an embedded directory with plain LDAP, LDAPS and StartTLS listeners: both bind modes
/// (including an Active Directory principal name), transport rules, trust, failover and rejected credentials.
public class LdapAuthenticatorTest {
  private static final String BASE = EmbeddedLdap.BASE;
  private static final String ALICE_PASSWORD = "alice-test-password";
  private static final SecretResolver SECRETS = EmbeddedLdap.SECRETS;

  private EmbeddedLdap _ldap;
  private int _ldapPort;
  private int _ldapsPort;
  private int _otherHostPort;
  private File _truststore;

  @BeforeClass
  public void startServer()
      throws Exception {
    _ldap = new EmbeddedLdap(
        "dn: uid=alice,ou=people," + BASE, "objectClass: inetOrgPerson", "uid: alice", "cn: Alice", "sn: A",
        "userPassword: " + ALICE_PASSWORD, "",
        "dn: uid=o\\,brien,ou=people," + BASE, "objectClass: inetOrgPerson", "uid: o,brien", "cn: OBrien", "sn: O",
        "userPassword: obrien-test-password", "",
        "dn: ou=Sales\\, East," + BASE, "objectClass: organizationalUnit", "ou: Sales, East", "",
        "dn: cn=bind\\, sales,ou=Sales\\, East," + BASE, "objectClass: person", "cn: bind, sales", "sn: s",
        "userPassword: sales-bind-test-password", "",
        "dn: uid=alice2,ou=people," + BASE, "objectClass: inetOrgPerson", "uid: alice2", "cn: Alice", "sn: A",
        "userPassword: other-test-password", "",
        // Active Directory style accounts: the principal name bob@example.com belongs to the account anna, not bob
        "dn: cn=anna,ou=people," + BASE, "objectClass: person", "cn: anna", "sn: A", "sAMAccountName: anna",
        "userPrincipalName: bob@example.com", "userPassword: anna-test-password", "",
        "dn: cn=bob,ou=people," + BASE, "objectClass: person", "cn: bob", "sn: B", "sAMAccountName: bob",
        "userPassword: bob-test-password", "",
        "dn: cn=carol,ou=people," + BASE, "objectClass: person", "cn: carol", "sn: C", "sAMAccountName: carol",
        "userPrincipalName: carol@example.com", "userPassword: carol-test-password");
    _ldapPort = _ldap._ldapPort;
    _ldapsPort = _ldap._ldapsPort;
    _otherHostPort = _ldap._otherHostPort;
    _truststore = _ldap._truststore;
  }

  @AfterClass
  public void stopServer() {
    _ldap.close();
  }

  @BeforeMethod
  public void resetCounters() {
    _ldap._binds.set(0);
  }

  Map<String, Object> ldaps() {
    return _ldap.ldaps();
  }

  static LdapAuthenticator authenticator(Map<String, Object> config) {
    return EmbeddedLdap.authenticator(config);
  }

  static AuthCredential basic(String user, String password) {
    return EmbeddedLdap.basic(user, password);
  }

  static void assertRefused(PinotAuthenticator authenticator, AuthCredential credential, String message) {
    AuthenticationException e =
        expectThrows(AuthenticationException.class, () -> authenticator.authenticate(credential));
    assertTrue(e.getMessage().startsWith(message), e.getMessage());
    assertEquals(e.getChallenge(), "Basic realm=\"pinot\"");
  }

  @Test
  public void testSearchThenBindOverLdaps() {
    LdapAuthenticator authenticator = authenticator(ldaps());
    PinotPrincipal principal = authenticator.authenticate(basic("alice", ALICE_PASSWORD));
    assertEquals(principal.getUser(), "alice");
    assertEquals(principal.getClaims().get("dn"), "uid=alice,ou=people," + BASE);
    assertFalse(principal.isServiceAccount());
    assertRefused(authenticator, basic("alice", "wrong"), "Invalid user name or password");
    assertRefused(authenticator, basic("nobody", "x"), "Invalid user name or password");
    // A user name with a DN special character is found by search
    assertEquals(authenticator.authenticate(basic("o,brien", "obrien-test-password")).getUser(), "o,brien");
  }

  @Test
  public void testEmptyPasswordIsRefusedWithoutABind() {
    LdapAuthenticator authenticator = authenticator(ldaps());
    _ldap._binds.set(0);
    assertRefused(authenticator, basic("alice", ""), "Invalid user name or password");
    // An empty password would be an unauthenticated bind, which directories accept: none is sent
    assertEquals(_ldap._binds.get(), 0);
  }

  @Test
  public void testFilterInjectionDoesNotMatchOtherEntries() {
    LdapAuthenticator authenticator = authenticator(ldaps());
    // Wildcards and filter syntax are escaped: none of these names finds alice (or any entry)
    for (String name : new String[]{"*", "al*", "alice)(uid=*", "*)(|(uid=*", "alice\\", "\u0000"}) {
      assertRefused(authenticator, basic(name, ALICE_PASSWORD), "Invalid user name or password");
    }
  }

  @Test
  public void testDirectBindWithDnPatternOverStartTls() {
    Map<String, Object> config = new HashMap<>();
    config.put("urls", "ldap://localhost:" + _ldapPort);
    config.put("start.tls", "true");
    config.put("truststore.path", _truststore.getAbsolutePath());
    config.put("truststore.password.alias", "ldap.truststore.password");
    config.put("bind.mode", "direct");
    config.put("user.dn.pattern", "uid={0},ou=people," + BASE);
    LdapAuthenticator authenticator = authenticator(config);
    PinotPrincipal principal = authenticator.authenticate(basic("alice", ALICE_PASSWORD));
    assertEquals(principal.getClaims().get("dn"), "uid=alice,ou=people," + BASE);
    // The name is escaped as a DN value
    assertEquals(authenticator.authenticate(basic("o,brien", "obrien-test-password")).getUser(), "o,brien");
    assertRefused(authenticator, basic("alice", "wrong"), "Invalid user name or password");
    assertRefused(authenticator, basic("alice,ou=services", ALICE_PASSWORD), "Invalid user name or password");
  }

  @Test
  public void testDirectBindWhereUsersMayOnlyReadTheirOwnEntry() {
    // Directory access rule: a user may read only their own entry. With a DN pattern the entry is read by its DN, so
    // a configured user search base (e.g. kept from search-then-bind) does not lock every user out
    Map<String, Object> config = ldaps();
    config.remove("bind.dn");
    config.remove("bind.password.alias");
    config.put("bind.mode", "direct");
    config.put("user.dn.pattern", "uid={0},ou=people," + BASE);
    _ldap._usersReadOnlySelf = true;
    try {
      LdapAuthenticator authenticator = authenticator(config);
      PinotPrincipal principal = authenticator.authenticate(basic("alice", ALICE_PASSWORD));
      assertEquals(principal.getUser(), "alice");
      assertEquals(principal.getClaims().get("dn"), "uid=alice,ou=people," + BASE);
      assertRefused(authenticator, basic("alice", "wrong"), "Invalid user name or password");
    } finally {
      _ldap._usersReadOnlySelf = false;
    }
  }

  @Test
  public void testDirectBindWithActiveDirectoryPrincipalName() {
    Map<String, Object> config = ldaps();
    config.remove("bind.dn");
    config.remove("bind.password.alias");
    config.put("bind.mode", "direct");
    config.put("user.dn.pattern", "{0}@example.com");
    config.put("user.search.filter", "(uid={0})");
    LdapAuthenticator authenticator = authenticator(config);
    assertEquals(authenticator.authenticate(basic("alice", ALICE_PASSWORD)).getClaims().get("dn"),
        "uid=alice,ou=people," + BASE);
    assertRefused(authenticator, basic("alice", "wrong"), "Invalid user name or password");
    // A principal-name pattern needs a search base to read the entry
    config.remove("user.search.base");
    expectThrows(IllegalArgumentException.class, () -> authenticator(config));
  }

  private Map<String, Object> principalNameConfig() {
    Map<String, Object> config = ldaps();
    config.remove("bind.dn");
    config.remove("bind.password.alias");
    config.put("bind.mode", "direct");
    config.put("user.dn.pattern", "{0}@example.com");
    config.put("user.search.filter", "(sAMAccountName={0})");
    config.put("user.name.attribute", "sAMAccountName");
    return config;
  }

  @Test
  public void testDirectBindWithPrincipalNameSignsInOnlyAsTheBoundAccount() {
    // bob@example.com is the principal name of the account anna: with anna's password it binds as anna, and the
    // filter finds the entry of bob. That sign-in must not yield bob
    LdapAuthenticator authenticator = authenticator(principalNameConfig());
    assertRefused(authenticator, basic("bob", "anna-test-password"), "Invalid user name or password");
    // Normal sign-ins: confirmed by the entry's principal name (carol), or by "Who am I?" (anna, whose principal name
    // is not anna@example.com)
    PinotPrincipal carol = authenticator.authenticate(basic("carol", "carol-test-password"));
    assertEquals(carol.getUser(), "carol");
    assertEquals(carol.getClaims().get("dn"), "cn=carol,ou=people," + BASE);
    PinotPrincipal anna = authenticator.authenticate(basic("anna", "anna-test-password"));
    assertEquals(anna.getUser(), "anna");
    assertEquals(anna.getClaims().get("dn"), "cn=anna,ou=people," + BASE);
  }

  @Test
  public void testDirectBindWithPrincipalNameAndActiveDirectoryWhoAmI() {
    // Active Directory answers "Who am I?" with DOMAIN\sAMAccountName
    _ldap._whoAmI = "account";
    try {
      LdapAuthenticator authenticator = authenticator(principalNameConfig());
      assertRefused(authenticator, basic("bob", "anna-test-password"), "Invalid user name or password");
      assertEquals(authenticator.authenticate(basic("anna", "anna-test-password")).getUser(), "anna");
      assertEquals(authenticator.authenticate(basic("carol", "carol-test-password")).getUser(), "carol");
    } finally {
      _ldap._whoAmI = "dn";
    }
  }

  @Test
  public void testDirectBindWithPrincipalNameRefusedWhenTheAccountCannotBeConfirmed() {
    // Without "Who am I?" only an entry carrying the bind name as its principal name is confirmed
    _ldap._whoAmI = "unsupported";
    try {
      LdapAuthenticator authenticator = authenticator(principalNameConfig());
      assertRefused(authenticator, basic("bob", "anna-test-password"), "Invalid user name or password");
      assertRefused(authenticator, basic("anna", "anna-test-password"), "Invalid user name or password");
      assertEquals(authenticator.authenticate(basic("carol", "carol-test-password")).getUser(), "carol");
    } finally {
      _ldap._whoAmI = "dn";
    }
  }

  @Test
  public void testTransportRules() {
    Map<String, Object> plain = ldaps();
    plain.put("urls", "ldap://localhost:" + _ldapPort);
    plain.remove("truststore.path");
    // Passwords in clear text only when explicitly allowed (tests)
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> authenticator(plain));
    assertTrue(e.getMessage().contains("clear text"), e.getMessage());
    plain.put("allow.insecure", "true");
    assertEquals(authenticator(plain).authenticate(basic("alice", ALICE_PASSWORD)).getUser(), "alice");
    // The server certificate must be trusted: without the trust store the connection is refused, never accepted
    Map<String, Object> untrusted = ldaps();
    untrusted.remove("truststore.path");
    untrusted.remove("truststore.password.alias");
    assertRefused(authenticator(untrusted), basic("alice", ALICE_PASSWORD), "Directory unavailable");
    // Host name verification: a trusted certificate issued for another host is refused
    Map<String, Object> otherHost = ldaps();
    otherHost.put("urls", "ldaps://localhost:" + _otherHostPort);
    assertRefused(authenticator(otherHost), basic("alice", ALICE_PASSWORD), "Directory unavailable");
    Map<String, Object> mixed = ldaps();
    mixed.put("start.tls", "true");
    expectThrows(IllegalArgumentException.class, () -> authenticator(mixed));
    Map<String, Object> mixedSchemes = ldaps();
    mixedSchemes.put("allow.insecure", "true");
    mixedSchemes.put("urls", "ldaps://localhost:" + _ldapsPort + ",ldap://localhost:" + _ldapPort);
    expectThrows(IllegalArgumentException.class, () -> authenticator(mixedSchemes));
  }

  @Test
  public void testTlsFailuresAreNotReportedAsUnreachable()
      throws Exception {
    String bindDn = "cn=pinot-bind,ou=services," + BASE;
    char[] bindPassword = EmbeddedLdap.BIND_PASSWORD.toCharArray();
    // Untrusted server certificate (JVM default trust store): a TLS failure, not an unreachable server
    Map<String, Object> untrusted = ldaps();
    untrusted.remove("truststore.path");
    untrusted.remove("truststore.password.alias");
    LdapDirectory.DirectoryUnavailableException e = expectThrows(LdapDirectory.DirectoryUnavailableException.class,
        () -> directory(untrusted).open(bindDn, bindPassword, false));
    assertTrue(e.getMessage().contains("TLS handshake failed"), e.getMessage());
    assertFalse(e.getMessage().contains("server unreachable"), e.getMessage());
    // Trusted certificate for another host name: also a TLS failure
    Map<String, Object> otherHost = ldaps();
    otherHost.put("urls", "ldaps://localhost:" + _otherHostPort);
    e = expectThrows(LdapDirectory.DirectoryUnavailableException.class,
        () -> directory(otherHost).open(bindDn, bindPassword, false));
    assertTrue(e.getMessage().contains("TLS handshake failed"), e.getMessage());
    // Nothing listening: still an unreachable server
    int closed;
    try (ServerSocket socket = new ServerSocket(0)) {
      closed = socket.getLocalPort();
    }
    Map<String, Object> down = ldaps();
    down.put("connect.timeout.ms", "1000");
    down.put("urls", "ldaps://localhost:" + closed);
    e = expectThrows(LdapDirectory.DirectoryUnavailableException.class,
        () -> directory(down).open(bindDn, bindPassword, false));
    assertTrue(e.getMessage().contains("server unreachable"), e.getMessage());
  }

  private static LdapDirectory directory(Map<String, Object> config) {
    return new LdapDirectory(new PinotConfiguration(config), EmbeddedLdap.SECRETS);
  }

  @Test
  public void testTrustStoreReadWithoutItsPasswordFailsTheStart() {
    // A PKCS12 trust store read without its password shows no certificates: refuse to start, naming the setting
    Map<String, Object> noPassword = ldaps();
    noPassword.remove("truststore.password.alias");
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> authenticator(noPassword));
    assertTrue(e.getMessage().contains("holds no trusted certificate"), e.getMessage());
    assertTrue(e.getMessage().contains("truststore.password.alias"), e.getMessage());
    // A wrong password is a load error that names the trust store
    SecretResolver wrong = alias -> alias.equals("ldap.truststore.password") ? "wrong".toCharArray()
        : EmbeddedLdap.SECRETS.resolve(alias);
    LdapAuthenticator authenticator = new LdapAuthenticator();
    e = expectThrows(IllegalArgumentException.class, () -> authenticator.init(new PinotConfiguration(ldaps()), wrong));
    assertTrue(e.getMessage().contains("cannot load truststore.path"), e.getMessage());
  }

  @Test
  public void testFailoverAndOutage()
      throws Exception {
    int closed;
    try (ServerSocket socket = new ServerSocket(0)) {
      closed = socket.getLocalPort();
    }
    Map<String, Object> config = ldaps();
    config.put("connect.timeout.ms", "1000");
    config.put("urls", "ldaps://localhost:" + closed + ",ldaps://localhost:" + _ldapsPort);
    assertEquals(authenticator(config).authenticate(basic("alice", ALICE_PASSWORD)).getUser(), "alice");
    config.put("urls", "ldaps://localhost:" + closed);
    assertRefused(authenticator(config), basic("alice", ALICE_PASSWORD), "Directory unavailable");
  }

  @Test
  public void testServiceUsersAndMalformedCredentials() {
    Map<String, Object> config = ldaps();
    config.put("service.users", "alice");
    LdapAuthenticator authenticator = authenticator(config);
    assertTrue(authenticator.authenticate(basic("alice", ALICE_PASSWORD)).isServiceAccount());
    assertRefused(authenticator, AuthCredential.parse("Basic !!!"), "Invalid user name or password");
    assertRefused(authenticator, AuthCredential.parse("Basic " + Base64.getEncoder().encodeToString(
        "no-colon".getBytes(StandardCharsets.UTF_8))), "Invalid user name or password");
    // Padding removed by a client is accepted
    String unpadded = Base64.getEncoder().withoutPadding().encodeToString(
        ("alice:" + ALICE_PASSWORD).getBytes(StandardCharsets.UTF_8));
    assertEquals(authenticator.authenticate(AuthCredential.parse("Basic " + unpadded)).getUser(), "alice");
  }

  @Test
  public void testOwnServiceAccountWithoutTheDirectory()
      throws Exception {
    int closed;
    try (ServerSocket socket = new ServerSocket(0)) {
      closed = socket.getLocalPort();
    }
    // The directory is unreachable from the start (a restart during an outage): nothing is cached
    Map<String, Object> config = ldaps();
    config.put("connect.timeout.ms", "1000");
    config.put("urls", "ldaps://localhost:" + closed);
    config.put("service.users", "alice");
    config.put("service.token.alias", "ldap.service.token");
    String token = "Basic " + Base64.getEncoder().encodeToString(("alice:" + ALICE_PASSWORD).getBytes(
        StandardCharsets.UTF_8));
    LdapAuthenticator authenticator = new LdapAuthenticator();
    authenticator.init(new PinotConfiguration(config),
        alias -> alias.equals("ldap.service.token") ? token.toCharArray() : SECRETS.resolve(alias));
    int binds = _ldap._binds.get();
    // Pinot's own service account with the password this process holds: accepted without the directory
    assertTrue(authenticator.authenticate(basic("alice", ALICE_PASSWORD)).isServiceAccount());
    assertEquals(authenticator.authenticate(basic("alice", ALICE_PASSWORD)).getUser(), "alice");
    assertEquals(_ldap._binds.get(), binds);
    // Another password of that account, or another user, still needs the directory
    assertRefused(authenticator, basic("alice", "not-the-service-password"), "Directory unavailable");
    assertRefused(authenticator, basic("alice2", "other-test-password"), "Directory unavailable");

    // With the directory up, other sign-ins are checked there as before
    Map<String, Object> up = ldaps();
    up.put("service.users", "alice");
    up.put("service.token.alias", "ldap.service.token");
    LdapAuthenticator reachable = new LdapAuthenticator();
    reachable.init(new PinotConfiguration(up),
        alias -> alias.equals("ldap.service.token") ? token.toCharArray() : SECRETS.resolve(alias));
    assertEquals(reachable.authenticate(basic("alice2", "other-test-password")).getUser(), "alice2");
    assertRefused(reachable, basic("alice", "wrong-password"), "Invalid user name or password");

    // The token's user must be one of the service users, and the token a Basic user:password credential
    Map<String, Object> notService = ldaps();
    notService.put("service.users", "svc-other");
    notService.put("service.token.alias", "ldap.service.token");
    expectThrows(IllegalArgumentException.class, () -> new LdapAuthenticator().init(new PinotConfiguration(
        notService), alias -> alias.equals("ldap.service.token") ? token.toCharArray() : SECRETS.resolve(alias)));
    expectThrows(IllegalArgumentException.class, () -> new LdapAuthenticator().init(new PinotConfiguration(config),
        alias -> alias.equals("ldap.service.token") ? "Basic !!!".toCharArray() : SECRETS.resolve(alias)));
  }

  @Test
  public void testDnWithCommaInAValue() {
    // Pinot's configuration drops the backslash of "\," (list separator): such a DN is refused at start with a hint,
    // and the equivalent hex escape \2C works
    Map<String, Object> config = ldaps();
    config.put("bind.dn", "cn=bind\\, sales,ou=Sales\\, East," + BASE);
    IllegalArgumentException e = expectThrows(IllegalArgumentException.class, () -> authenticator(config));
    assertTrue(e.getMessage().contains("\\2C"), e.getMessage());
    config.put("bind.dn", "cn=bind\\2C sales,ou=Sales\\2C East," + BASE);
    Map<String, Object> secrets = new HashMap<>(config);
    LdapAuthenticator authenticator = new LdapAuthenticator();
    authenticator.init(new PinotConfiguration(secrets), alias -> alias.equals("ldap.bind.password")
        ? "sales-bind-test-password".toCharArray() : SECRETS.resolve(alias));
    assertEquals(authenticator.authenticate(basic("alice", ALICE_PASSWORD)).getUser(), "alice");
  }

  @Test
  public void testSelectedThroughTheSpi() {
    Map<String, Object> config = new HashMap<>();
    config.put("pinot.auth.method", "ldap");
    ldaps().forEach((k, v) -> config.put("pinot.auth.ldap." + k, v));
    PinotAuthenticator authenticator = AuthMethodSelector.create(new PinotConfiguration(config), SECRETS);
    assertTrue(authenticator instanceof LdapAuthenticator);
    assertEquals(authenticator.authenticate(basic("alice", ALICE_PASSWORD)).getUser(), "alice");
  }

  @Test
  public void testConfigurationErrors() {
    Map<String, Object> noUrls = ldaps();
    noUrls.remove("urls");
    expectThrows(IllegalArgumentException.class, () -> authenticator(noUrls));
    Map<String, Object> noBind = ldaps();
    noBind.remove("bind.dn");
    expectThrows(IllegalArgumentException.class, () -> authenticator(noBind));
    Map<String, Object> badMode = ldaps();
    badMode.put("bind.mode", "anonymous");
    expectThrows(IllegalArgumentException.class, () -> authenticator(badMode));
    Map<String, Object> badFilter = ldaps();
    badFilter.put("user.search.filter", "(uid=alice)");
    expectThrows(IllegalArgumentException.class, () -> authenticator(badFilter));
    Map<String, Object> badAlias = ldaps();
    badAlias.put("bind.password.alias", "missing");
    expectThrows(IllegalArgumentException.class, () -> authenticator(badAlias));
  }
}
