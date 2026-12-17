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

import java.util.Map;
import java.util.Set;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.PinotPrincipal;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import static org.apache.pinot.plugin.auth.ldap.EmbeddedLdap.BASE;
import static org.apache.pinot.plugin.auth.ldap.EmbeddedLdap.authenticator;
import static org.apache.pinot.plugin.auth.ldap.EmbeddedLdap.basic;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// User name and group modes of [LdapAuthenticator] against an OpenLDAP-style tree (`uid`, `groupOfNames`) and an
/// Active Directory-style one (`sAMAccountName`, `memberOf`, nested groups through the in-chain matching rule).
public class LdapGroupsTest {
  private static final String PEOPLE = "ou=people," + BASE;
  private static final String GROUPS = "ou=groups," + BASE;
  private static final String FRANK_DN = "cn=Frank Smith," + PEOPLE;

  private EmbeddedLdap _ldap;

  @BeforeClass
  public void startServer()
      throws Exception {
    _ldap = new EmbeddedLdap(
        // OpenLDAP style
        "dn: uid=alice," + PEOPLE, "objectClass: inetOrgPerson", "uid: alice", "cn: Alice", "sn: A",
        "userPassword: alice-pw", "",
        "dn: uid=bob," + PEOPLE, "objectClass: inetOrgPerson", "uid: bob", "cn: Bob", "sn: B",
        "userPassword: bob-pw", "",
        "dn: uid=Dave," + PEOPLE, "objectClass: inetOrgPerson", "uid: Dave", "cn: Dave", "sn: D",
        "userPassword: dave-pw", "",
        // Active Directory style: the entry is named by its display name, the sign-in name is sAMAccountName and
        // the direct groups are listed in memberOf
        "dn: " + FRANK_DN, "objectClass: user", "cn: Frank Smith", "sAMAccountName: FSmith",
        "memberOf: CN=Finance," + GROUPS, "userPassword: frank-pw", "",
        "dn: cn=analysts," + GROUPS, "objectClass: groupOfNames", "cn: analysts", "member: uid=alice," + PEOPLE, "",
        "dn: cn=Finance," + GROUPS, "objectClass: groupOfNames", "cn: Finance", "member: " + FRANK_DN, "",
        // Nested: the analysts and Finance groups are members of all-staff
        "dn: cn=all-staff," + GROUPS, "objectClass: groupOfNames", "cn: all-staff", "member: cn=analysts," + GROUPS,
        "member: cn=Finance," + GROUPS);
  }

  @AfterClass
  public void stopServer() {
    _ldap.close();
  }

  private Map<String, Object> config(String... settings) {
    Map<String, Object> config = _ldap.ldaps();
    for (int i = 0; i < settings.length; i += 2) {
      config.put(settings[i], settings[i + 1]);
    }
    return config;
  }

  @Test
  public void testGroupSearchAndNestedGroups() {
    PinotPrincipal alice = authenticator(config("group.mode", "search", "group.search.base", GROUPS))
        .authenticate(basic("alice", "alice-pw"));
    assertEquals(alice.getGroups(), Set.of("analysts"));
    // Directories without a chain rule: nested groups by searching again with each group's DN
    alice = authenticator(config("group.mode", "search", "group.search.base", GROUPS, "group.nested", "true"))
        .authenticate(basic("alice", "alice-pw"));
    assertEquals(alice.getGroups(), Set.of("analysts", "all-staff"));
    // Depth limit
    alice = authenticator(config("group.mode", "search", "group.search.base", GROUPS, "group.nested", "true",
        "group.nested.depth", "0")).authenticate(basic("alice", "alice-pw"));
    assertEquals(alice.getGroups(), Set.of("analysts"));
    PinotPrincipal bob = authenticator(config("group.mode", "search", "group.search.base", GROUPS))
        .authenticate(basic("bob", "bob-pw"));
    assertEquals(bob.getGroups(), Set.of());
    // Default: no groups from the directory
    assertEquals(authenticator(config()).authenticate(basic("alice", "alice-pw")).getGroups(), Set.of());
  }

  @Test
  public void testActiveDirectoryMemberOfAndUserName() {
    PinotPrincipal frank = authenticator(config("user.search.filter", "(sAMAccountName={0})", "user.name.attribute",
        "sAMAccountName", "group.mode", "memberof")).authenticate(basic("fsmith", "frank-pw"));
    // Lower-cased, as Ranger UserSync names users and groups
    assertEquals(frank.getUser(), "fsmith");
    assertEquals(frank.getGroups(), Set.of("finance"));
    assertEquals(frank.getClaims().get("dn"), FRANK_DN);
  }

  @Test
  public void testActiveDirectoryInChainRule() {
    _ldap._searchFilters.clear();
    PinotPrincipal frank = authenticator(config("user.search.filter", "(sAMAccountName={0})", "user.name.attribute",
        "sAMAccountName", "group.mode", "search", "group.search.base", GROUPS, "group.search.filter",
        "(member:" + EmbeddedLdap.IN_CHAIN + ":={1})")).authenticate(basic("fsmith", "frank-pw"));
    assertEquals(frank.getGroups(), Set.of("finance", "all-staff"));
    // The server got the chain rule with the user's DN
    assertTrue(_ldap._searchFilters.stream().anyMatch(f -> f.contains(EmbeddedLdap.IN_CHAIN) && f.contains("Frank")),
        _ldap._searchFilters.toString());
  }

  @Test
  public void testSearchReferencesFromTheDomainRoot() {
    // Active Directory answers a search from the domain root with the entries and references to its other
    // partitions; the references are not followed and must not fail the sign-in or the group lookup
    _ldap._sendReferences = true;
    try {
      PinotPrincipal frank = authenticator(config("user.search.base", BASE, "user.search.filter",
          "(sAMAccountName={0})", "user.name.attribute", "sAMAccountName", "group.mode", "search",
          "group.search.base", BASE, "group.search.filter", "(member:" + EmbeddedLdap.IN_CHAIN + ":={1})"))
          .authenticate(basic("fsmith", "frank-pw"));
      assertEquals(frank.getUser(), "fsmith");
      assertEquals(frank.getGroups(), Set.of("finance", "all-staff"));
    } finally {
      _ldap._sendReferences = false;
    }
    expectThrows(IllegalArgumentException.class, () -> authenticator(config("referral", "sometimes")));
  }

  @Test
  public void testFollowedReferralToAnotherServerUsesTheTrustStore()
      throws Exception {
    // The groups live on a second LDAPS server, signed by its own private CA; the first server refers group searches
    // to it. The connection JNDI opens to follow the referral (during the search, after the context was created) must
    // check that server's certificate against truststore.path too, not the JVM's default trust store
    try (EmbeddedLdap remote = new EmbeddedLdap("dn: cn=remote-team," + GROUPS, "objectClass: groupOfNames",
        "cn: remote-team", "member: uid=alice," + PEOPLE)) {
      _ldap._referenceBase = GROUPS;
      _ldap._referenceUrl = "ldaps://localhost:" + remote._ldapsPort + "/" + GROUPS;
      try {
        Map<String, Object> config = config("group.mode", "search", "group.search.base", GROUPS, "referral", "follow",
            "truststore.path", EmbeddedLdap.truststore(_ldap, remote).getAbsolutePath());
        PinotPrincipal alice = authenticator(config).authenticate(basic("alice", "alice-pw"));
        assertEquals(alice.getGroups(), Set.of("analysts", "remote-team"));
        // Without following, the referred groups are not seen
        config.put("referral", "ignore");
        alice = authenticator(config).authenticate(basic("alice", "alice-pw"));
        assertEquals(alice.getGroups(), Set.of("analysts"));
        // The referred server's certificate is checked: a trust store without it refuses the sign-in
        config.put("referral", "follow");
        config.put("truststore.path", EmbeddedLdap.truststore(_ldap).getAbsolutePath());
        AuthenticationException e = expectThrows(AuthenticationException.class,
            () -> authenticator(config).authenticate(basic("alice", "alice-pw")));
        assertEquals(e.getMessage(), "Directory unavailable");
      } finally {
        _ldap._referenceBase = null;
        _ldap._referenceUrl = null;
      }
    }
  }

  @Test
  public void testFollowedReferralFromStartTlsUsesTheTrustStore()
      throws Exception {
    // As above with StartTLS to the first server: the referred LDAPS server's certificate is checked against
    // truststore.path, and a referral to a plain ldap:// server is refused (JNDI would bind there without StartTLS,
    // sending the password in clear text)
    try (EmbeddedLdap remote = new EmbeddedLdap("dn: cn=remote-team," + GROUPS, "objectClass: groupOfNames",
        "cn: remote-team", "member: uid=alice," + PEOPLE)) {
      _ldap._referenceBase = GROUPS;
      _ldap._referenceUrl = "ldaps://localhost:" + remote._ldapsPort + "/" + GROUPS;
      try {
        Map<String, Object> config = config("urls", "ldap://localhost:" + _ldap._ldapPort, "start.tls", "true",
            "group.mode", "search", "group.search.base", GROUPS, "referral", "follow",
            "truststore.path", EmbeddedLdap.truststore(_ldap, remote).getAbsolutePath());
        for (String bindMode : new String[]{"search", "direct"}) {
          config.put("bind.mode", bindMode);
          config.put("user.dn.pattern", "uid={0}," + PEOPLE);
          PinotPrincipal alice = authenticator(config).authenticate(basic("alice", "alice-pw"));
          assertEquals(alice.getGroups(), Set.of("analysts", "remote-team"), bindMode);
        }
        config.put("bind.mode", "search");
        // The referred server's certificate is checked: a trust store without it refuses the sign-in
        Map<String, Object> untrusted = new java.util.HashMap<>(config);
        untrusted.put("truststore.path", EmbeddedLdap.truststore(_ldap).getAbsolutePath());
        AuthenticationException e = expectThrows(AuthenticationException.class,
            () -> authenticator(untrusted).authenticate(basic("alice", "alice-pw")));
        assertEquals(e.getMessage(), "Directory unavailable");
        // A referral to plain ldap:// is not followed in clear text
        _ldap._referenceUrl = "ldap://localhost:" + remote._ldapPort + "/" + GROUPS;
        e = expectThrows(AuthenticationException.class,
            () -> authenticator(config).authenticate(basic("alice", "alice-pw")));
        assertEquals(e.getMessage(), "Directory unavailable");
      } finally {
        _ldap._referenceBase = null;
        _ldap._referenceUrl = null;
      }
    }
  }

  @Test
  public void testCaseOfNames() {
    PinotPrincipal dave = authenticator(config()).authenticate(basic("dave", "dave-pw"));
    assertEquals(dave.getUser(), "dave");
    dave = authenticator(config("user.name.lowercase", "false")).authenticate(basic("dave", "dave-pw"));
    assertEquals(dave.getUser(), "Dave");
    PinotPrincipal frank = authenticator(config("user.search.filter", "(sAMAccountName={0})", "user.name.attribute",
        "sAMAccountName", "group.mode", "memberof", "group.name.lowercase", "false"))
        .authenticate(basic("fsmith", "frank-pw"));
    assertEquals(frank.getGroups(), Set.of("Finance"));
  }

  @Test
  public void testRequiredGroup() {
    LdapAuthenticator authenticator = authenticator(config("group.mode", "search", "group.search.base", GROUPS,
        "group.nested", "true", "required.group", "All-Staff"));
    assertEquals(authenticator.authenticate(basic("alice", "alice-pw")).getUser(), "alice");
    AuthenticationException e =
        expectThrows(AuthenticationException.class, () -> authenticator.authenticate(basic("bob", "bob-pw")));
    assertEquals(e.getMessage(), "Invalid user name or password");
  }

  /// Direct bind as `uid={0}` (or `cn={0}`) under ou=people, with or without the bind account of [#config].
  private Map<String, Object> direct(String rdn, boolean bindAccount, String... settings) {
    Map<String, Object> config = config(settings);
    config.put("bind.mode", "direct");
    config.put("user.dn.pattern", rdn + "={0}," + PEOPLE);
    if (!bindAccount) {
      config.remove("bind.dn");
      config.remove("bind.password.alias");
    }
    return config;
  }

  @Test
  public void testDirectBindLooksUpGroupsWithTheBindAccount() {
    // Users may read their own entry but not the groups: a group search with their own connection finds nothing,
    // without an error. With a bind account the groups are looked up with it and are complete
    _ldap._usersSeeNoGroups = true;
    try {
      PinotPrincipal alice = authenticator(direct("uid", true, "group.mode", "search", "group.search.base", GROUPS,
          "group.nested", "true")).authenticate(basic("alice", "alice-pw"));
      assertEquals(alice.getUser(), "alice");
      assertEquals(alice.getGroups(), Set.of("analysts", "all-staff"));
      // memberOf is read again with the bind account
      PinotPrincipal frank = authenticator(direct("cn", true, "user.name.attribute", "sAMAccountName", "group.mode",
          "memberof")).authenticate(basic("Frank Smith", "frank-pw"));
      assertEquals(frank.getUser(), "fsmith");
      assertEquals(frank.getGroups(), Set.of("finance"));
      // The user's password is still checked by the user's own bind
      assertRefused(authenticator(direct("uid", true, "group.mode", "search", "group.search.base", GROUPS)),
          "alice", "wrong", "Invalid user name or password");
    } finally {
      _ldap._usersSeeNoGroups = false;
    }
    // A wrong bind-account password is the directory's configuration, not the user's wrong password
    LdapAuthenticator wrongBindPassword = new LdapAuthenticator();
    wrongBindPassword.init(new PinotConfiguration(
        direct("uid", true, "group.mode", "search", "group.search.base", GROUPS)),
        alias -> alias.equals("ldap.bind.password") ? "wrong".toCharArray() : EmbeddedLdap.SECRETS.resolve(alias));
    assertRefused(wrongBindPassword, "alice", "alice-pw", "Directory unavailable");
    // bind.dn and bind.password.alias go together
    Map<String, Object> halfAccount = direct("uid", true, "group.mode", "search", "group.search.base", GROUPS);
    halfAccount.remove("bind.password.alias");
    expectThrows(IllegalArgumentException.class, () -> authenticator(halfAccount));
  }

  @Test
  public void testDirectBindWithoutBindAccountRefusesAnUnreadableGroupSearch() {
    Map<String, Object> config = direct("cn", false, "user.name.attribute", "sAMAccountName", "group.mode", "search",
        "group.search.base", GROUPS);
    assertEquals(authenticator(config).authenticate(basic("Frank Smith", "frank-pw")).getGroups(), Set.of("finance"));
    _ldap._usersSeeNoGroups = true;
    try {
      // Frank's entry lists a group under the group search base in memberOf, the search finds none: the directory's
      // answer is inconsistent and the sign-in is refused, not let through without groups
      assertRefused(authenticator(config), "Frank Smith", "frank-pw", "Directory unavailable");
      // An entry without memberOf cannot be told apart from a user without groups
      assertEquals(authenticator(direct("uid", false, "group.mode", "search", "group.search.base", GROUPS))
          .authenticate(basic("alice", "alice-pw")).getGroups(), Set.of());
      // A memberOf group outside the group search base is not expected in its results
      Map<String, Object> elsewhere = direct("cn", false, "user.name.attribute", "sAMAccountName", "group.mode",
          "search", "group.search.base", "ou=services," + BASE);
      assertEquals(authenticator(elsewhere).authenticate(basic("Frank Smith", "frank-pw")).getGroups(), Set.of());
    } finally {
      _ldap._usersSeeNoGroups = false;
    }
  }

  private static void assertRefused(LdapAuthenticator authenticator, String user, String password, String message) {
    AuthenticationException e =
        expectThrows(AuthenticationException.class, () -> authenticator.authenticate(basic(user, password)));
    assertEquals(e.getMessage(), message);
  }

  @Test
  public void testFailedGroupLookupRefusesTheSignIn() {
    // Without its groups a principal could escape a group's deny rule: the sign-in is refused, not let through
    LdapAuthenticator authenticator =
        authenticator(config("group.mode", "search", "group.search.base", "ou=missing," + BASE));
    AuthenticationException e =
        expectThrows(AuthenticationException.class, () -> authenticator.authenticate(basic("alice", "alice-pw")));
    assertEquals(e.getMessage(), "Directory unavailable");
    expectThrows(IllegalArgumentException.class, () -> authenticator(config("group.mode", "search")));
    expectThrows(IllegalArgumentException.class, () -> authenticator(config("group.mode", "everything")));
  }
}
