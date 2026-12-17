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

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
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
    try (LogCapture log = new LogCapture(LdapDirectory.class)) {
      assertEquals(authenticator(plain).authenticate(basic("alice", ALICE_PASSWORD)).getUser(), "alice");
      // Allowed, but never silently: the start-up log names the URL that sends passwords in clear text
      assertEquals(log._lines.size(), 1, log._lines.toString());
      String warning = log._lines.get(0);
      assertTrue(warning.startsWith("WARN ") && warning.contains("'ldap://localhost:" + _ldapPort + "'")
          && warning.contains("clear text") && warning.contains("allow.insecure"), warning);
      // Not for StartTLS or LDAPS, also with allow.insecure=true
      Map<String, Object> startTls = new HashMap<>(plain);
      startTls.put("start.tls", "true");
      authenticator(startTls);
      Map<String, Object> ldaps = ldaps();
      ldaps.put("allow.insecure", "true");
      authenticator(ldaps);
      assertEquals(log._lines.size(), 1, log._lines.toString());
    }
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

  @Test(timeOut = 30_000)
  public void testStalledStartTlsHandshakeTimesOut()
      throws Exception {
    // A server that accepts StartTLS and then never answers the TLS handshake: the sign-in must fail within the read
    // timeout, not hang
    try (StalledStartTlsServer server = new StalledStartTlsServer()) {
      Map<String, Object> config = new HashMap<>();
      config.put("urls", "ldap://127.0.0.1:" + server._socket.getLocalPort());
      config.put("start.tls", "true");
      config.put("connect.timeout.ms", "1000");
      config.put("read.timeout.ms", "1000");
      config.put("bind.mode", "direct");
      config.put("user.dn.pattern", "uid={0},ou=people," + BASE);
      long start = System.nanoTime();
      LdapDirectory.DirectoryUnavailableException e = expectThrows(LdapDirectory.DirectoryUnavailableException.class,
          () -> directory(config).authenticate("alice", ALICE_PASSWORD.toCharArray()));
      long elapsedMs = (System.nanoTime() - start) / 1_000_000;
      assertTrue(server._startTlsRequests.get() > 0, "the client never asked for StartTLS");
      assertTrue(e.getMessage().contains("no answer in time"), e.getMessage());
      assertTrue(elapsedMs < 10_000, "took " + elapsedMs + " ms");
      assertRefused(authenticator(config), basic("alice", ALICE_PASSWORD), "Directory unavailable");
    }
  }

  @Test
  public void testStartTlsConnectionOutlivesTheHandshakeTimeout()
      throws Exception {
    // The handshake's socket timeout is lifted after the handshake: an idle StartTLS connection stays usable
    Map<String, Object> config = new HashMap<>();
    config.put("urls", "ldap://localhost:" + _ldapPort);
    config.put("start.tls", "true");
    config.put("truststore.path", _truststore.getAbsolutePath());
    config.put("truststore.password.alias", "ldap.truststore.password");
    config.put("read.timeout.ms", "300");
    config.put("bind.mode", "direct");
    config.put("user.dn.pattern", "uid={0},ou=people," + BASE);
    String dn = "uid=alice,ou=people," + BASE;
    javax.naming.ldap.LdapContext context = directory(config).open(dn, ALICE_PASSWORD.toCharArray(), false);
    try {
      Thread.sleep(1000);
      assertEquals(context.getAttributes(dn, new String[]{"uid"}).get("uid").get(), "alice");
    } finally {
      LdapDirectory.close(context);
    }
  }

  @Test(timeOut = 30_000)
  public void testTricklingStartTlsHandshakeIsBoundedInTotal()
      throws Exception {
    // A server that answers the TLS handshake one byte at a time, each byte well within the read timeout: the
    // handshake as a whole must still end within the read timeout (a 16 KB record at this pace takes half an hour)
    try (StalledStartTlsServer server = new StalledStartTlsServer(100)) {
      Map<String, Object> config = new HashMap<>();
      config.put("urls", "ldap://127.0.0.1:" + server._socket.getLocalPort());
      config.put("start.tls", "true");
      config.put("connect.timeout.ms", "1000");
      config.put("read.timeout.ms", "1500");
      config.put("bind.mode", "direct");
      config.put("user.dn.pattern", "uid={0},ou=people," + BASE);
      long start = System.nanoTime();
      LdapDirectory.DirectoryUnavailableException e = expectThrows(LdapDirectory.DirectoryUnavailableException.class,
          () -> directory(config).authenticate("alice", ALICE_PASSWORD.toCharArray()));
      long elapsedMs = (System.nanoTime() - start) / 1_000_000;
      assertTrue(e.getMessage().contains("no answer in time"), e.getMessage());
      assertTrue(elapsedMs < 10_000, "took " + elapsedMs + " ms");
      // The client kept reading: no single read timed out
      assertTrue(server._handshakeBytes.get() > 5, "sent " + server._handshakeBytes.get() + " bytes");
    }
  }

  /// A plain LDAP server that answers a bind and the StartTLS request with success, then reads whatever the client
  /// sends (its TLS ClientHello) and never answers, or, with a trickle interval, answers it with the start of a 16 KB
  /// TLS handshake record, one byte per interval.
  private static final class StalledStartTlsServer implements AutoCloseable {
    final ServerSocket _socket;
    final AtomicInteger _startTlsRequests = new AtomicInteger();
    final AtomicInteger _handshakeBytes = new AtomicInteger();
    private final List<Socket> _clients = new CopyOnWriteArrayList<>();
    private final long _trickleMs;

    StalledStartTlsServer()
        throws IOException {
      this(0);
    }

    StalledStartTlsServer(long trickleMs)
        throws IOException {
      _trickleMs = trickleMs;
      _socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
      Thread acceptor = new Thread(this::accept, "stalled-starttls");
      acceptor.setDaemon(true);
      acceptor.start();
    }

    private void accept() {
      while (!_socket.isClosed()) {
        try {
          Socket client = _socket.accept();
          _clients.add(client);
          Thread handler = new Thread(() -> serve(client), "stalled-starttls-client");
          handler.setDaemon(true);
          handler.start();
        } catch (IOException e) {
          return;
        }
      }
    }

    private void serve(Socket client) {
      try {
        DataInputStream in = new DataInputStream(client.getInputStream());
        OutputStream out = client.getOutputStream();
        while (true) {
          if (in.read() != 0x30) {
            break;  // not an LDAP message: the TLS handshake started
          }
          byte[] message = new byte[length(in)];
          in.readFully(message);
          // messageID: INTEGER (tag 0x02, short length), then the protocol operation
          int idLength = message[1];
          byte[] id = Arrays.copyOfRange(message, 0, 2 + idLength);
          int operation = message[2 + idLength] & 0xff;
          byte[] response;
          if (operation == 0x60) {
            // BindResponse: success
            response = new byte[]{0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00};
          } else if (operation == 0x77) {
            // ExtendedResponse: success, responseName = the StartTLS OID
            _startTlsRequests.incrementAndGet();
            byte[] oid = "1.3.6.1.4.1.1466.20037".getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            body.write(new byte[]{0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, (byte) 0x8a, (byte) oid.length});
            body.write(oid);
            response = concat(new byte[]{0x78, (byte) body.size()}, body.toByteArray());
          } else {
            continue;
          }
          byte[] content = concat(id, response);
          out.write(concat(new byte[]{0x30, (byte) content.length}, content));
          out.flush();
        }
        if (_trickleMs > 0) {
          // TLS record header: handshake, TLS 1.2, 16384 bytes; then the body, one byte at a time
          byte[] header = {0x16, 0x03, 0x03, 0x40, 0x00};
          for (int i = 0; ; i++) {
            out.write(i < header.length ? header[i] : 0);
            out.flush();
            _handshakeBytes.incrementAndGet();
            Thread.sleep(_trickleMs);
          }
        }
        // Stall: swallow the handshake, answer nothing, keep the connection open
        byte[] buffer = new byte[4096];
        while (in.read(buffer) >= 0) {
          // nothing
        }
      } catch (IOException | InterruptedException e) {
        // closed
      }
    }

    private static int length(DataInputStream in)
        throws IOException {
      int first = in.readUnsignedByte();
      if (first < 0x80) {
        return first;
      }
      int length = 0;
      for (int i = 0; i < (first & 0x7f); i++) {
        length = (length << 8) | in.readUnsignedByte();
      }
      return length;
    }

    private static byte[] concat(byte[] a, byte[] b) {
      byte[] result = Arrays.copyOf(a, a.length + b.length);
      System.arraycopy(b, 0, result, a.length, b.length);
      return result;
    }

    @Override
    public void close()
        throws IOException {
      _socket.close();
      for (Socket client : _clients) {
        client.close();
      }
    }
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
  public void testServiceUsersAreMatchedLikeUserNames()
      throws Exception {
    // Pinot user names are lower-cased by default: service.users is compared the same way, whatever its case
    Map<String, Object> config = ldaps();
    config.put("service.users", " Alice ");
    PinotPrincipal alice = authenticator(config).authenticate(basic("alice", ALICE_PASSWORD));
    assertEquals(alice.getUser(), "alice");
    assertTrue(alice.isServiceAccount());
    assertTrue(authenticator(config).authenticate(basic("ALICE", ALICE_PASSWORD)).isServiceAccount());
    // With user.name.lowercase=false names keep their case, and so does service.users
    config.put("user.name.lowercase", "false");
    assertFalse(authenticator(config).authenticate(basic("alice", ALICE_PASSWORD)).isServiceAccount());
    config.put("service.users", "alice");
    assertTrue(authenticator(config).authenticate(basic("alice", ALICE_PASSWORD)).isServiceAccount());

    // Pinot's own service account (checked locally, the directory unreachable): same rule
    int closed;
    try (ServerSocket socket = new ServerSocket(0)) {
      closed = socket.getLocalPort();
    }
    Map<String, Object> local = ldaps();
    local.put("connect.timeout.ms", "1000");
    local.put("urls", "ldaps://localhost:" + closed);
    local.put("service.users", "ALICE");
    local.put("service.token.alias", "ldap.service.token");
    String token = "Basic " + Base64.getEncoder().encodeToString(("Alice:" + ALICE_PASSWORD).getBytes(
        StandardCharsets.UTF_8));
    SecretResolver secrets = alias -> alias.equals("ldap.service.token") ? token.toCharArray() : SECRETS.resolve(alias);
    LdapAuthenticator authenticator = new LdapAuthenticator();
    authenticator.init(new PinotConfiguration(local), secrets);
    PinotPrincipal service = authenticator.authenticate(basic("alice", ALICE_PASSWORD));
    assertEquals(service.getUser(), "alice");
    assertTrue(service.isServiceAccount());
    assertEquals(authenticator.authenticate(basic("Alice", ALICE_PASSWORD)).getUser(), "alice");
    assertRefused(authenticator, basic("alice", "not-the-service-password"), "Directory unavailable");
    // Case-sensitive names: the token's user must be listed exactly, and the sign-in must use that name
    local.put("user.name.lowercase", "false");
    expectThrows(IllegalArgumentException.class,
        () -> new LdapAuthenticator().init(new PinotConfiguration(local), secrets));
    local.put("service.users", "Alice");
    LdapAuthenticator caseSensitive = new LdapAuthenticator();
    caseSensitive.init(new PinotConfiguration(local), secrets);
    assertEquals(caseSensitive.authenticate(basic("Alice", ALICE_PASSWORD)).getUser(), "Alice");
    assertRefused(caseSensitive, basic("alice", ALICE_PASSWORD), "Directory unavailable");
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
