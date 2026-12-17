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

import com.unboundid.asn1.ASN1OctetString;
import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedExtendedResult;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedSearchRequest;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedSimpleBindRequest;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedSimpleBindResult;
import com.unboundid.ldap.listener.interceptor.InMemoryOperationInterceptor;
import com.unboundid.ldap.sdk.BindResult;
import com.unboundid.ldap.sdk.ExtendedResult;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ReadOnlySearchRequest;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchRequest;
import com.unboundid.ldap.sdk.SearchResultReference;
import com.unboundid.ldap.sdk.SearchScope;
import com.unboundid.ldap.sdk.SimpleBindRequest;
import com.unboundid.ldap.sdk.extensions.WhoAmIExtendedRequest;
import com.unboundid.util.ssl.KeyStoreKeyManager;
import com.unboundid.util.ssl.SSLUtil;
import com.unboundid.util.ssl.TrustAllTrustManager;
import com.unboundid.util.ssl.cert.ManageCertificates;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.annotation.Nullable;
import org.apache.pinot.plugin.auth.spi.AuthCredential;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.spi.env.PinotConfiguration;


/// An embedded directory for the LDAP method's tests: an in-memory server with plain LDAP (StartTLS-capable), LDAPS
/// and a second LDAPS listener whose certificate names another host, plus a trust store an operator would build. It
/// imitates Active Directory behaviours: a user principal name (`alice@example.com`) is accepted as bind name (the
/// entry whose `userPrincipalName` it is, else the entry whose `sAMAccountName` is the part before `@`, else
/// `uid=alice,ou=people`); the in-chain matching rule (`member:1.2.840.113556.1.4.1941:=<dn>`) is answered with the
/// groups reached through nested membership; and, when asked, "Who am I?" is answered as `u:EXAMPLE\<sAMAccountName>`.
/// Schema checking is off, so entries may carry `memberOf`, `userPrincipalName` and `sAMAccountName`.
final class EmbeddedLdap implements AutoCloseable {
  static final String BASE = "dc=example,dc=com";
  static final String IN_CHAIN = "1.2.840.113556.1.4.1941";
  static final String BIND_PASSWORD = "bind-test-password";
  private static final String TRUSTSTORE_PASSWORD = "truststore-test-password";
  private static final char[] KEYSTORE_PASSWORD = "server-keystore-test-password".toCharArray();

  static final SecretResolver SECRETS = alias -> {
    switch (alias) {
      case "ldap.bind.password":
        return BIND_PASSWORD.toCharArray();
      case "ldap.truststore.password":
        return TRUSTSTORE_PASSWORD.toCharArray();
      default:
        throw new IllegalArgumentException("unknown alias " + alias);
    }
  };

  final InMemoryDirectoryServer _server;
  final File _truststore;
  final int _ldapPort;
  final int _ldapsPort;
  final int _otherHostPort;
  /// The certificate of the `ldaps` listener (self-signed: its own private CA)
  final Certificate _certificate;
  final AtomicInteger _binds = new AtomicInteger();
  /// Active Directory style account lockout: after this many wrong passwords an account refuses every bind, also with
  /// the right password (0 = off).
  volatile int _lockoutThreshold;
  final Map<String, AtomicInteger> _wrongPasswords = new ConcurrentHashMap<>();
  final Map<String, AtomicInteger> _bindsByName = new ConcurrentHashMap<>();
  final List<String> _searchFilters = new CopyOnWriteArrayList<>();
  /// Active Directory style search references sent with every subtree search from the base (off by default).
  volatile boolean _sendReferences;
  /// A search reference to this URL sent with every search of the base `_referenceBase` (off when null).
  @Nullable
  volatile String _referenceBase;
  @Nullable
  volatile String _referenceUrl;
  /// Access rule of many directories: a user bound as an entry under ou=people may read only that entry (searches of
  /// any other base answer "no such object", as OpenLDAP does for a base the connection may not read). Off by default.
  volatile boolean _usersReadOnlySelf;
  /// Access rule of other directories: a user bound as an entry under ou=people may not read the groups, and a search
  /// of ou=groups answers no entries (not an error), as a directory does for entries the connection may not read. Off
  /// by default.
  volatile boolean _usersSeeNoGroups;
  /// Delay of every bind, so that parallel sign-ins overlap (0 = none).
  volatile long _bindDelayMs;
  /// The answer to "Who am I?": `dn` (the bound DN, as OpenLDAP answers), `account` (`u:EXAMPLE\<sAMAccountName>`,
  /// as Active Directory answers) or `unsupported` (protocolError, as a server without the operation answers).
  volatile String _whoAmI = "dn";
  final Map<Long, String> _boundDnByConnection = new ConcurrentHashMap<>();

  EmbeddedLdap(String... ldif)
      throws Exception {
    File serverKeyStore = selfSignedCertificate("localhost", "127.0.0.1");
    File otherHostKeyStore = selfSignedCertificate("other.invalid", null);
    SSLUtil serverSsl = new SSLUtil(new KeyStoreKeyManager(serverKeyStore, KEYSTORE_PASSWORD, "PKCS12", null),
        new TrustAllTrustManager());
    SSLUtil otherHostSsl = new SSLUtil(new KeyStoreKeyManager(otherHostKeyStore, KEYSTORE_PASSWORD, "PKCS12", null),
        new TrustAllTrustManager());
    InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig(BASE);
    config.setSchema(null);
    InetAddress loopback = InetAddress.getByName("localhost");
    config.setListenerConfigs(
        InMemoryListenerConfig.createLDAPConfig("ldap", loopback, 0, serverSsl.createSSLSocketFactory()),
        InMemoryListenerConfig.createLDAPSConfig("ldaps", loopback, 0, serverSsl.createSSLServerSocketFactory(), null),
        InMemoryListenerConfig.createLDAPSConfig("ldaps-other-host", loopback, 0,
            otherHostSsl.createSSLServerSocketFactory(), null));
    config.addInMemoryOperationInterceptor(new InMemoryOperationInterceptor() {
      @Override
      public void processSimpleBindRequest(InMemoryInterceptedSimpleBindRequest request) {
        _binds.incrementAndGet();
        if (_bindDelayMs > 0) {
          try {
            Thread.sleep(_bindDelayMs);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        }
        SimpleBindRequest bind = request.getRequest();
        String name = bind.getBindDN();
        _bindsByName.computeIfAbsent(name.toLowerCase(Locale.ROOT), k -> new AtomicInteger()).incrementAndGet();
        if (name.endsWith("@example.com")) {
          request.setRequest(new SimpleBindRequest(principalNameDn(name), bind.getPassword().getValue()));
        }
      }

      @Override
      public void processExtendedResult(InMemoryInterceptedExtendedResult result) {
        if (!WhoAmIExtendedRequest.WHO_AM_I_REQUEST_OID.equals(result.getRequest().getOID())
            || "dn".equals(_whoAmI)) {
          return;
        }
        int messageId = result.getResult().getMessageID();
        if ("unsupported".equals(_whoAmI)) {
          result.setResult(new ExtendedResult(messageId, ResultCode.PROTOCOL_ERROR, "unsupported extended operation",
              null, null, null, null, null));
          return;
        }
        String dn = _boundDnByConnection.get(result.getConnectionID());
        String account = dn == null ? null : accountName(dn);
        result.setResult(new ExtendedResult(messageId, ResultCode.SUCCESS, null, null, null, null,
            new ASN1OctetString(account == null ? "" : "u:EXAMPLE\\" + account), null));
      }

      @Override
      public void processSimpleBindResult(InMemoryInterceptedSimpleBindResult result) {
        String dn = result.getRequest().getBindDN().toLowerCase(Locale.ROOT);
        if (result.getResult().getResultCode() == ResultCode.SUCCESS) {
          _boundDnByConnection.put(result.getConnectionID(), dn);
        }
        if (dn.isEmpty() || _lockoutThreshold <= 0) {
          return;
        }
        AtomicInteger wrong = _wrongPasswords.computeIfAbsent(dn, k -> new AtomicInteger());
        if (result.getResult().getResultCode() != ResultCode.SUCCESS) {
          wrong.incrementAndGet();
        }
        if (wrong.get() >= _lockoutThreshold) {
          result.setResult(new BindResult(result.getResult().getMessageID(), ResultCode.INVALID_CREDENTIALS,
              "80090308: LdapErr: DSID-0C09030B, data 775 (account locked)", null, null, null));
        }
      }

      @Override
      public void processSearchRequest(InMemoryInterceptedSearchRequest request)
          throws LDAPException {
        ReadOnlySearchRequest search = request.getRequest();
        String bound = _boundDnByConnection.get(request.getConnectionID());
        if (_usersReadOnlySelf && bound != null && bound.endsWith(",ou=people," + BASE.toLowerCase(Locale.ROOT))
            && !(search.getScope() == SearchScope.BASE && bound.equalsIgnoreCase(search.getBaseDN()))) {
          throw new LDAPException(ResultCode.NO_SUCH_OBJECT, "no such object");
        }
        if (_usersSeeNoGroups && bound != null && bound.endsWith(",ou=people," + BASE.toLowerCase(Locale.ROOT))
            && search.getBaseDN().toLowerCase(Locale.ROOT).endsWith("ou=groups," + BASE.toLowerCase(Locale.ROOT))) {
          SearchRequest hidden = search.duplicate();
          hidden.setFilter(Filter.createEqualityFilter("cn", "\u0000none"));
          request.setRequest(hidden);
          return;
        }
        if (_sendReferences && BASE.equalsIgnoreCase(search.getBaseDN())) {
          // As Active Directory does for its other partitions on a search from the domain root
          request.sendSearchReference(new SearchResultReference(
              new String[]{"ldap://ForestDnsZones.example.com/DC=ForestDnsZones," + BASE}, null));
        }
        String referenceBase = _referenceBase;
        if (referenceBase != null && referenceBase.equalsIgnoreCase(search.getBaseDN())) {
          request.sendSearchReference(new SearchResultReference(new String[]{_referenceUrl}, null));
        }
        String filter = search.getFilter().toString();
        _searchFilters.add(filter);
        Filter inChain = findInChain(search.getFilter());
        if (inChain != null) {
          // Active Directory's in-chain rule: every group the DN reaches through nested membership
          List<Filter> groups = new ArrayList<>();
          for (String group : nestedGroups(inChain.getAssertionValue(), new ArrayList<>())) {
            groups.add(Filter.createEqualityFilter("entryDN", group));
          }
          SearchRequest rewritten = search.duplicate();
          rewritten.setFilter(groups.isEmpty() ? Filter.createEqualityFilter("cn", "\u0000none")
              : Filter.createORFilter(groups));
          request.setRequest(rewritten);
        }
      }
    });
    _server = new InMemoryDirectoryServer(config);
    _server.add("dn: " + BASE, "objectClass: domain", "dc: example");
    for (String ou : new String[]{"people", "groups", "services"}) {
      _server.add("dn: ou=" + ou + "," + BASE, "objectClass: organizationalUnit", "ou: " + ou);
    }
    _server.add("dn: cn=pinot-bind,ou=services," + BASE, "objectClass: person", "cn: pinot-bind", "sn: bind",
        "userPassword: " + BIND_PASSWORD);
    if (ldif.length > 0) {
      _server.importFromLDIF(false, ldifFile(ldif));
    }
    _server.startListening();
    _ldapPort = _server.getListenPort("ldap");
    _ldapsPort = _server.getListenPort("ldaps");
    _otherHostPort = _server.getListenPort("ldaps-other-host");

    _certificate = certificate(serverKeyStore);
    _truststore = truststore(Map.of("ldap", _certificate, "other-host", certificate(otherHostKeyStore)));
  }

  /// A trust store (password alias `ldap.truststore.password`) that trusts the `ldaps` listeners of these servers.
  static File truststore(EmbeddedLdap... servers)
      throws Exception {
    Map<String, Certificate> certificates = new HashMap<>();
    for (int i = 0; i < servers.length; i++) {
      certificates.put("ldap-" + i, servers[i]._certificate);
    }
    return truststore(certificates);
  }

  private static File truststore(Map<String, Certificate> certificates)
      throws Exception {
    KeyStore trust = KeyStore.getInstance("PKCS12");
    trust.load(null, null);
    for (Map.Entry<String, Certificate> certificate : certificates.entrySet()) {
      trust.setCertificateEntry(certificate.getKey(), certificate.getValue());
    }
    File file = File.createTempFile("ldap-trust", ".p12");
    file.deleteOnExit();
    try (OutputStream out = new FileOutputStream(file)) {
      trust.store(out, TRUSTSTORE_PASSWORD.toCharArray());
    }
    return file;
  }

  @Nullable
  private static Filter findInChain(Filter filter) {
    if (filter.getFilterType() == Filter.FILTER_TYPE_EXTENSIBLE_MATCH && IN_CHAIN.equals(filter.getMatchingRuleID())) {
      return filter;
    }
    for (Filter component : filter.getComponents()) {
      Filter found = findInChain(component);
      if (found != null) {
        return found;
      }
    }
    return null;
  }

  /// The entry a principal name binds as, as Active Directory resolves it.
  private String principalNameDn(String name) {
    try {
      List<com.unboundid.ldap.sdk.SearchResultEntry> found = _server.search(BASE, SearchScope.SUB,
          Filter.createEqualityFilter("userPrincipalName", name)).getSearchEntries();
      if (found.size() == 1) {
        return found.get(0).getDN();
      }
      String account = name.substring(0, name.indexOf('@'));
      found = _server.search(BASE, SearchScope.SUB, Filter.createEqualityFilter("sAMAccountName", account))
          .getSearchEntries();
      return found.size() == 1 ? found.get(0).getDN() : "uid=" + account + ",ou=people," + BASE;
    } catch (LDAPException e) {
      throw new IllegalStateException(e);
    }
  }

  @Nullable
  private String accountName(String dn) {
    try {
      com.unboundid.ldap.sdk.Entry entry = _server.getEntry(dn);
      return entry == null ? null : entry.getAttributeValue("sAMAccountName");
    } catch (LDAPException e) {
      throw new IllegalStateException(e);
    }
  }

  /// Groups with `member: <dn>`, then their groups, and so on.
  private List<String> nestedGroups(String dn, List<String> seen)
      throws LDAPException {
    for (com.unboundid.ldap.sdk.SearchResultEntry group : _server.search("ou=groups," + BASE,
        com.unboundid.ldap.sdk.SearchScope.SUB, Filter.createEqualityFilter("member", dn)).getSearchEntries()) {
      if (!seen.contains(group.getDN())) {
        seen.add(group.getDN());
        nestedGroups(group.getDN(), seen);
      }
    }
    return seen;
  }

  private static String ldifFile(String... lines)
      throws Exception {
    File file = File.createTempFile("ldap-entries", ".ldif");
    file.deleteOnExit();
    try (OutputStream out = new FileOutputStream(file)) {
      out.write(String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
      out.write('\n');
    }
    return file.getAbsolutePath();
  }

  /// Search-then-bind over LDAPS with the trust store and the bind account.
  Map<String, Object> ldaps() {
    Map<String, Object> config = new HashMap<>();
    config.put("urls", "ldaps://localhost:" + _ldapsPort);
    config.put("truststore.path", _truststore.getAbsolutePath());
    config.put("truststore.password.alias", "ldap.truststore.password");
    config.put("bind.dn", "cn=pinot-bind,ou=services," + BASE);
    config.put("bind.password.alias", "ldap.bind.password");
    config.put("user.search.base", "ou=people," + BASE);
    return config;
  }

  static LdapAuthenticator authenticator(Map<String, Object> config) {
    LdapAuthenticator authenticator = new LdapAuthenticator();
    authenticator.init(new PinotConfiguration(config), SECRETS);
    return authenticator;
  }

  static AuthCredential basic(String user, String password) {
    return AuthCredential.parse("Basic " + Base64.getEncoder().encodeToString(
        (user + ":" + password).getBytes(StandardCharsets.UTF_8)));
  }

  /// A PKCS12 key store with a self-signed EC certificate for the host name (and IP address, if given).
  private static File selfSignedCertificate(String host, @Nullable String ip)
      throws Exception {
    File keyStore = File.createTempFile("ldap-server", ".p12");
    keyStore.delete();
    keyStore.deleteOnExit();
    List<String> args = new ArrayList<>(List.of("generate-self-signed-certificate", "--keystore",
        keyStore.getAbsolutePath(), "--keystore-password", new String(KEYSTORE_PASSWORD), "--keystore-type", "PKCS12",
        "--alias", "server", "--subject-dn", "CN=" + host, "--key-algorithm", "EC", "--key-size-bits", "256",
        "--signature-algorithm", "SHA256withECDSA", "--subject-alternative-name-dns", host));
    if (ip != null) {
      args.addAll(List.of("--subject-alternative-name-ip-address", ip));
    }
    OutputStream quiet = OutputStream.nullOutputStream();
    ResultCode result = ManageCertificates.main(null, quiet, quiet, args.toArray(new String[0]));
    if (result != ResultCode.SUCCESS) {
      throw new IllegalStateException("cannot create a test certificate: " + result);
    }
    return keyStore;
  }

  private static Certificate certificate(File keyStore)
      throws Exception {
    KeyStore source = KeyStore.getInstance("PKCS12");
    try (InputStream in = new FileInputStream(keyStore)) {
      source.load(in, KEYSTORE_PASSWORD);
    }
    return source.getCertificate(source.aliases().nextElement());
  }

  /// Binds the directory received with this bind name (DN or principal name).
  int binds(String name) {
    AtomicInteger count = _bindsByName.get(name.toLowerCase(Locale.ROOT));
    return count == null ? 0 : count.get();
  }

  /// Whether the directory locked the account.
  boolean locked(String dn) {
    AtomicInteger wrong = _wrongPasswords.get(dn.toLowerCase(Locale.ROOT));
    return _lockoutThreshold > 0 && wrong != null && wrong.get() >= _lockoutThreshold;
  }

  @Override
  public void close() {
    _server.shutDown(true);
  }
}
