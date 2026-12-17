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

import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.annotation.Nullable;
import javax.naming.AuthenticationException;
import javax.naming.CommunicationException;
import javax.naming.Context;
import javax.naming.InvalidNameException;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.PartialResultException;
import javax.naming.ServiceUnavailableException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.ExtendedRequest;
import javax.naming.ldap.ExtendedResponse;
import javax.naming.ldap.InitialLdapContext;
import javax.naming.ldap.LdapContext;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.StartTlsRequest;
import javax.naming.ldap.StartTlsResponse;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import org.apache.pinot.plugin.auth.spi.SecretResolver;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// Connections to the directory of the `ldap` method, with the JDK's JNDI LDAP provider: transport security,
/// failover, timeouts and the two ways of checking a user's password.
///
/// - Transport: every URL must be `ldaps://`, or `ldap://` with `start.tls=true`; plain `ldap://` without StartTLS is
///   refused unless `allow.insecure=true` (tests only, logged as a warning at start), because the user's password is
///   sent in the bind. Server
///   certificates are checked against `truststore.path` (type `truststore.type`, default PKCS12, password from the
///   credential store alias `truststore.password.alias`) or the JVM's default trust store, and the host name must match
///   the certificate.
/// - Failover: `urls` is a comma-separated list; the servers are tried in order until one accepts the connection,
///   each within `connect.timeout.ms` (default 5000); answers must come within `read.timeout.ms` (default 10000),
///   which also bounds each read of the StartTLS handshake and the handshake as a whole. A wrong password is never
///   retried on another server.
/// - `bind.mode=search` (default): the bind account (`bind.dn`, password from the credential store alias
///   `bind.password.alias`) searches `user.search.base` (scope `user.search.scope` = `subtree` (default) or
///   `one`) with `user.search.filter` (default `(uid={0})`, `{0}` = the escaped login name); exactly one entry must
///   match, then the user binds as that entry with the password. Bind-account connections are pooled by JNDI: plain
///   `ldap://` by default, `ldaps://` when the JVM sets `com.sun.jndi.ldap.connect.pool.protocol=plain ssl`; StartTLS
///   connections are not pooled.
/// - `bind.mode=direct`: the user binds as `user.dn.pattern` with `{0}` = the login name, e.g.
///   `uid={0},ou=people,dc=example,dc=com` (the name is escaped as a DN value) or an Active Directory user principal
///   name `{0}@corp.example.com`; the entry is then read with the user's own connection: with a DN pattern by the bound
///   DN (an entry can read itself, also where users may read nothing else; `user.search.base` is not used), with a
///   principal-name pattern, which is not a DN, by search (`user.search.base`, required, + `user.search.filter`).
///   The entry found must then be the account the password was checked for, or the sign-in is refused: its
///   `userPrincipalName` equals the bind name, or the server's "Who am I?" answer (RFC 4532, supported by Active
///   Directory and OpenLDAP) names it, by DN or as `<DOMAIN>\<sAMAccountName>`. Otherwise a principal name owned by
///   one account (`bob@corp.example.com` as the `userPrincipalName` of the account `alice`) could sign in as the
///   entry the filter finds for `bob`.
///
/// User name and groups (looked up with the bind account's connection in search mode; in direct mode the user's entry
/// is read with the user's own connection, the groups with the bind account when `bind.dn` and `bind.password.alias`
/// are set, else also with the user's own connection):
/// - `user.name.attribute` (default `uid`; `sAMAccountName` for Active Directory): the Pinot user name, lower-cased
///   unless `user.name.lowercase=false`, so it equals the name Ranger UserSync creates; the login name when the entry
///   has no such attribute.
/// - `group.mode` = `none` (default), `memberof` (the DNs in `group.memberof.attribute`, default `memberOf`, named by
///   their first RDN value, e.g. `cn`) or `search`: `group.search.base` (required) searched with `group.search.filter`
///   (default `(member={1})`; `{0}` = user name, `{1}` = user DN, both escaped), names from `group.name.attribute`
///   (default `cn`). Nested groups: on Active Directory set the filter to `(member:1.2.840.113556.1.4.1941:={1})`
///   (the server resolves the chain); elsewhere `group.nested=true` searches again with each group's DN as `{1}`, up
///   to `group.nested.depth` (default 5) levels. Group names are lower-cased unless `group.name.lowercase=false`.
/// - A failed group lookup refuses the sign-in: a principal without its groups could escape a deny rule of a group.
///   Directories that let users read their own entry but not the groups answer a group search with the user's
///   connection with no entries, not an error. So in direct mode without a bind account and with `group.mode=search`
///   the user's `memberOf` (`group.memberof.attribute`) is read too, and a search that finds no group although
///   `memberOf` lists one under `group.search.base` refuses the sign-in. Where users may not read the groups (or
///   their own `memberOf`), set a bind account for direct mode with groups.
///
/// Referrals: `referral` = `ignore` (default) keeps the entries of the server asked and drops search references (Active
/// Directory returns them for its other partitions on a search from the domain root); `follow` chases them (the
/// referred servers must be reachable with the same credentials; with LDAPS or StartTLS they must be `ldaps://`
/// servers, whose certificates are checked like the configured servers' (`truststore.path`); an `ldap://` referral
/// fails, as JNDI would bind there without StartTLS, sending the password in clear text).
///
/// DN settings (`bind.dn`, `user.search.base`, `group.search.base`, `user.dn.pattern`) are checked when the role
/// starts. Pinot's configuration treats `,` as a list separator and drops the backslash of `\,`, so a comma inside a
/// value (`CN=Doe\, John`) must be written as the equivalent hex escape `\2C` (`CN=Doe\2C John`).
///
/// Thread-safe after construction.
final class LdapDirectory {
  private static final Logger LOGGER = LoggerFactory.getLogger(LdapDirectory.class);
  static final String CONTEXT_FACTORY = "com.sun.jndi.ldap.LdapCtxFactory";
  static final String USER_PRINCIPAL_NAME = "userPrincipalName";
  static final String ACCOUNT_NAME = "sAMAccountName";

  enum BindMode {
    SEARCH, DIRECT
  }

  enum GroupMode {
    NONE, MEMBEROF, SEARCH
  }

  /// The password was wrong, the user is unknown or ambiguous, or the account cannot sign in.
  static final class InvalidCredentialsException extends Exception {
    InvalidCredentialsException(String message) {
      super(message);
    }
  }

  /// No directory server could be reached or answered in time.
  static final class DirectoryUnavailableException extends Exception {
    DirectoryUnavailableException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  /// A user found in the directory: DN and the attributes read with it.
  static final class Entry {
    final String _dn;
    final Attributes _attributes;

    Entry(String dn, Attributes attributes) {
      _dn = dn;
      _attributes = attributes;
    }
  }

  /// An authenticated user: DN, Pinot user name and groups.
  static final class User {
    final String _dn;
    final String _name;
    final Set<String> _groups;

    User(String dn, String name, Set<String> groups) {
      _dn = dn;
      _name = name;
      _groups = groups;
    }
  }

  private final List<String> _urls;
  private final boolean _startTls;
  private final boolean _ldaps;
  private final BindMode _bindMode;
  @Nullable
  private final SSLSocketFactory _sslFactory;
  private final int _connectTimeoutMs;
  private final int _readTimeoutMs;
  @Nullable
  private final String _bindDn;
  @Nullable
  private final String _bindPasswordAlias;
  private final SecretResolver _secrets;
  @Nullable
  private final String _userSearchBase;
  private final String _userSearchFilter;
  private final int _userSearchScope;
  @Nullable
  private final String _userDnPattern;
  private final String[] _returnedAttributes;
  /// Attributes read by a direct bind with a principal name: also those that confirm the bound account
  private final String[] _principalNameAttributes;
  private final boolean _followReferrals;
  private final String _userNameAttribute;
  private final boolean _userNameLowercase;
  private final GroupMode _groupMode;
  private final String _memberOfAttribute;
  @Nullable
  private final String _groupSearchBase;
  private final String _groupSearchFilter;
  private final String _groupNameAttribute;
  private final boolean _groupNested;
  private final int _groupNestedDepth;
  private final boolean _groupNameLowercase;
  /// Direct mode with a bind account: the groups are looked up with the bind account, not the user's connection
  private final boolean _groupsByBindAccount;

  LdapDirectory(PinotConfiguration config, SecretResolver secrets) {
    _secrets = secrets;
    String referral = config.getProperty("referral", "ignore").trim().toLowerCase(Locale.ROOT);
    if (!referral.equals("ignore") && !referral.equals("follow")) {
      throw new IllegalArgumentException("LDAP: referral must be ignore or follow, not '" + referral + "'");
    }
    _followReferrals = referral.equals("follow");
    _userNameAttribute = config.getProperty("user.name.attribute", "uid").trim();
    _userNameLowercase = config.getProperty("user.name.lowercase", true);
    String groupMode = config.getProperty("group.mode", "none").trim().toUpperCase(Locale.ROOT);
    try {
      _groupMode = GroupMode.valueOf(groupMode);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("LDAP: group.mode must be none, memberof or search, not '" + groupMode + "'");
    }
    _memberOfAttribute = config.getProperty("group.memberof.attribute", "memberOf").trim();
    _groupSearchBase = trimToNull(config.getProperty("group.search.base"));
    _groupSearchFilter = config.getProperty("group.search.filter", "(member={1})").trim();
    _groupNameAttribute = config.getProperty("group.name.attribute", "cn").trim();
    _groupNested = config.getProperty("group.nested", false);
    _groupNestedDepth = config.getProperty("group.nested.depth", 5);
    _groupNameLowercase = config.getProperty("group.name.lowercase", true);
    if (_groupMode == GroupMode.SEARCH && _groupSearchBase == null) {
      throw new IllegalArgumentException("LDAP: group.mode=search needs group.search.base");
    }
    _urls = new ArrayList<>();
    for (String url : config.getProperty("urls", "").split(",")) {
      if (!url.trim().isEmpty()) {
        _urls.add(url.trim());
      }
    }
    if (_urls.isEmpty()) {
      throw new IllegalArgumentException("LDAP: urls must name at least one ldaps:// or ldap:// server");
    }
    _startTls = config.getProperty("start.tls", false);
    boolean allowInsecure = config.getProperty("allow.insecure", false);
    boolean anyLdaps = false;
    for (String url : _urls) {
      String scheme;
      try {
        scheme = URI.create(url).getScheme();
      } catch (IllegalArgumentException e) {
        throw new IllegalArgumentException("LDAP: malformed URL '" + url + "'");
      }
      if ("ldaps".equalsIgnoreCase(scheme)) {
        anyLdaps = true;
      } else if (!"ldap".equalsIgnoreCase(scheme)) {
        throw new IllegalArgumentException("LDAP: unsupported URL '" + url + "' (ldaps:// or ldap://)");
      } else if (!_startTls && !allowInsecure) {
        throw new IllegalArgumentException("LDAP: '" + url + "' would send passwords in clear text: use ldaps://, "
            + "start.tls=true, or allow.insecure=true for tests");
      } else if (!_startTls) {
        LOGGER.warn("LDAP: '{}' is plain ldap:// without StartTLS: user and bind passwords are sent in clear text "
            + "(allowed by allow.insecure=true, meant for tests only; use ldaps:// or start.tls=true)", url);
      }
    }
    if (anyLdaps && _startTls) {
      throw new IllegalArgumentException("LDAP: start.tls applies to ldap:// URLs only; do not mix it with ldaps://");
    }
    _ldaps = anyLdaps;
    for (String url : _urls) {
      // JNDI uses one socket setting for all URLs of a connection
      if (_ldaps != "ldaps".equalsIgnoreCase(URI.create(url).getScheme())) {
        throw new IllegalArgumentException("LDAP: urls mix ldaps:// and ldap://; use one scheme for all servers");
      }
    }
    _sslFactory = sslFactory(config, secrets);
    _connectTimeoutMs = config.getProperty("connect.timeout.ms", 5000);
    _readTimeoutMs = config.getProperty("read.timeout.ms", 10000);
    String mode = config.getProperty("bind.mode", "search").trim().toUpperCase(Locale.ROOT);
    try {
      _bindMode = BindMode.valueOf(mode);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("LDAP: bind.mode must be search or direct, not '" + mode + "'");
    }
    _userSearchBase = trimToNull(config.getProperty("user.search.base"));
    _userSearchFilter = config.getProperty("user.search.filter", "(uid={0})").trim();
    String scope = config.getProperty("user.search.scope", "subtree").trim().toLowerCase(Locale.ROOT);
    if (!scope.equals("subtree") && !scope.equals("one")) {
      throw new IllegalArgumentException("LDAP: user.search.scope must be subtree or one");
    }
    _userSearchScope = scope.equals("one") ? SearchControls.ONELEVEL_SCOPE : SearchControls.SUBTREE_SCOPE;
    _userDnPattern = trimToNull(config.getProperty("user.dn.pattern"));
    _bindDn = trimToNull(config.getProperty("bind.dn"));
    _bindPasswordAlias = trimToNull(config.getProperty("bind.password.alias"));
    if (_bindMode == BindMode.SEARCH) {
      if (_bindDn == null || _bindPasswordAlias == null || _userSearchBase == null) {
        throw new IllegalArgumentException("LDAP: bind.mode=search needs bind.dn, bind.password.alias and "
            + "user.search.base");
      }
    } else if ((_bindDn == null) != (_bindPasswordAlias == null)) {
      throw new IllegalArgumentException("LDAP: set bind.dn and bind.password.alias together (with bind.mode=direct "
          + "they name the account that looks up the groups)");
    } else if (_userDnPattern == null || !_userDnPattern.contains("{0}")) {
      throw new IllegalArgumentException("LDAP: bind.mode=direct needs user.dn.pattern with {0}");
    } else if (!_userDnPattern.contains("=") && _userSearchBase == null) {
      throw new IllegalArgumentException("LDAP: user.dn.pattern '" + _userDnPattern
          + "' is a principal name, not a DN: set user.search.base (and user.search.filter, e.g. "
          + "(sAMAccountName={0})) to read the user's entry");
    }
    if (_bindPasswordAlias != null) {
      _secrets.resolve(_bindPasswordAlias);  // fail at start, not at the first sign-in
    }
    _groupsByBindAccount = _bindMode == BindMode.DIRECT && _bindDn != null && _groupMode != GroupMode.NONE;
    // Direct mode searching the groups with the user's own connection also reads memberOf, to notice a group search
    // the user may not read (see #checkGroupSearch)
    _returnedAttributes = _groupMode == GroupMode.MEMBEROF
        || (_bindMode == BindMode.DIRECT && _groupMode == GroupMode.SEARCH && !_groupsByBindAccount)
        ? new String[]{_userNameAttribute, _memberOfAttribute} : new String[]{_userNameAttribute};
    _principalNameAttributes = Arrays.copyOf(_returnedAttributes, _returnedAttributes.length + 2);
    _principalNameAttributes[_returnedAttributes.length] = USER_PRINCIPAL_NAME;
    _principalNameAttributes[_returnedAttributes.length + 1] = ACCOUNT_NAME;
    checkDn("bind.dn", _bindDn);
    checkDn("user.search.base", _userSearchBase);
    checkDn("group.search.base", _groupSearchBase);
    if (_userDnPattern != null && _userDnPattern.contains("=")) {
      checkDn("user.dn.pattern", _userDnPattern.replace("{0}", "x"));
    }
    if (!_userSearchFilter.contains("{0}")) {
      throw new IllegalArgumentException("LDAP: user.search.filter must contain {0}");
    }
  }

  BindMode getBindMode() {
    return _bindMode;
  }

  /// A user name as Pinot names the users of this directory: trimmed, and lower-cased unless
  /// `user.name.lowercase=false`. Applied to the names read from the directory and to names compared with them
  /// (`service.users`, Pinot's own service account).
  String userName(String name) {
    String trimmed = name.trim();
    return _userNameLowercase ? trimmed.toLowerCase(Locale.ROOT) : trimmed;
  }

  /// Checks the password and returns the user with name and groups.
  User authenticate(String login, char[] password)
      throws InvalidCredentialsException, DirectoryUnavailableException {
    if (password.length == 0) {
      // An empty password makes a "simple" bind unauthenticated, which servers accept: never send one
      throw new InvalidCredentialsException("empty password");
    }
    // Every connection of this sign-in, also those JNDI opens during a search to follow a referral, gets the
    // truststore's factory; the contexts do not outlive this call
    try (LdapSocketFactory.Scope ignored = trustScope()) {
      return authenticateInScope(login, password);
    }
  }

  private User authenticateInScope(String login, char[] password)
      throws InvalidCredentialsException, DirectoryUnavailableException {
    if (_bindMode == BindMode.SEARCH) {
      LdapContext service = openBindAccount();
      try {
        Entry entry = findUser(service, login, _returnedAttributes);
        close(open(entry._dn, password, false));
        return user(service, entry, login, false);
      } finally {
        close(service);
      }
    }
    // In a DN the name is a value and is escaped as such; a principal name (user@domain) is passed as typed
    String bindName = LdapEscaping.format(_userDnPattern,
        _userDnPattern.contains("=") ? LdapEscaping.dnValue(login) : login, null);
    LdapContext context = open(bindName, password, false);
    Entry entry;
    try {
      if (!_userDnPattern.contains("=")) {
        // A principal name is not a DN: the entry is found by search, and must be the account the password was
        // checked for. Nothing else ties the two: on Active Directory, 'bob@corp' binds as the account whose
        // userPrincipalName is bob@corp, which need not be the entry the filter finds for 'bob'
        entry = findUser(context, login, _principalNameAttributes);
        confirmBoundAccount(context, bindName, entry);
      } else {
        // The bind proved the entry's DN: read it directly. A search of user.search.base would need the user to read
        // the base, which many directories do not allow (users may only read their own entry)
        try {
          entry = new Entry(bindName, context.getAttributes(bindName, _returnedAttributes));
        } catch (NamingException e) {
          throw unavailable("reading the user's entry", e);
        }
      }
      if (!_groupsByBindAccount) {
        return user(context, entry, login, false);
      }
    } finally {
      close(context);
    }
    // Directories often let users read their own entry but not the groups, and then answer a group search with the
    // user's connection with no entries instead of an error: the bind account looks the groups up, as in search mode
    LdapContext service = openBindAccount();
    try {
      return user(service, entry, login, true);
    } finally {
      close(service);
    }
  }

  /// A connection bound as the bind account. A refused bind-account password is a configuration problem, not the
  /// user's: it is reported as an unavailable directory, never as a wrong password of the user.
  private LdapContext openBindAccount()
      throws DirectoryUnavailableException {
    try {
      return open(_bindDn, secret(_bindPasswordAlias), true);
    } catch (InvalidCredentialsException e) {
      throw new DirectoryUnavailableException("LDAP directory unavailable (the directory refused the password of "
          + "bind.dn '" + _bindDn + "': check bind.password.alias)", null);
    }
  }

  /// The Pinot user name and the groups of an entry, the groups read with the given connection. `readMemberOf`: the
  /// entry was read with another connection; its `memberOf` is read again with this one.
  private User user(LdapContext context, Entry entry, String login, boolean readMemberOf)
      throws DirectoryUnavailableException {
    String name = login;
    try {
      Attribute attribute = entry._attributes.get(_userNameAttribute);
      if (attribute != null && attribute.get() != null) {
        name = attribute.get().toString().trim();
      }
    } catch (NamingException e) {
      throw unavailable("reading the user name", e);
    }
    name = userName(name);
    Set<String> groups = new LinkedHashSet<>();
    try {
      if (_groupMode == GroupMode.MEMBEROF) {
        Attributes attributes = readMemberOf
            ? context.getAttributes(new LdapName(entry._dn), new String[]{_memberOfAttribute}) : entry._attributes;
        for (String group : values(attributes.get(_memberOfAttribute))) {
          groups.add(groupName(rdnValue(group)));
        }
      } else if (_groupMode == GroupMode.SEARCH) {
        searchGroups(context, name, entry._dn, groups);
        if (_bindMode == BindMode.DIRECT && !_groupsByBindAccount) {
          checkGroupSearch(entry, groups);
        }
      }
    } catch (NamingException e) {
      throw unavailable("looking up the user's groups", e);
    }
    return new User(entry._dn, name, Collections.unmodifiableSet(groups));
  }

  /// Refuses a direct-mode sign-in whose group search, run with the user's own connection, found no group although the
  /// user's entry lists groups under `group.search.base` in `memberOf`. Directories that let users read their own
  /// entry but not the groups answer such a search with no entries instead of an error; signing in without the groups
  /// would let the user escape the deny rules of those groups.
  private void checkGroupSearch(Entry entry, Set<String> found)
      throws NamingException, DirectoryUnavailableException {
    if (!found.isEmpty()) {
      return;
    }
    LdapName base = new LdapName(_groupSearchBase);
    int listed = 0;
    for (String group : values(entry._attributes.get(_memberOfAttribute))) {
      if (new LdapName(group).startsWith(base)) {
        listed++;
      }
    }
    if (listed > 0) {
      throw new DirectoryUnavailableException("LDAP group lookup inconsistent: the user's entry (" + entry._dn
          + ") lists " + listed + " group(s) under group.search.base in " + _memberOfAttribute + ", but the group "
          + "search with the user's own connection found none, probably because users may not read the groups; set "
          + "bind.dn and bind.password.alias to look the groups up with the bind account", null);
    }
  }

  private static List<String> values(@Nullable Attribute attribute)
      throws NamingException {
    List<String> values = new ArrayList<>();
    if (attribute != null) {
      NamingEnumeration<?> all = attribute.getAll();
      while (all.hasMore()) {
        values.add(all.next().toString());
      }
    }
    return values;
  }

  /// Groups whose filter matches the user (and, with `group.nested`, the groups of those groups).
  private void searchGroups(LdapContext context, String name, String dn, Set<String> groups)
      throws NamingException {
    String escapedName = LdapEscaping.filterValue(name);
    Set<String> seen = new LinkedHashSet<>();
    List<String> level = List.of(dn);
    for (int depth = 0; !level.isEmpty() && depth <= (_groupNested ? _groupNestedDepth : 0); depth++) {
      List<String> next = new ArrayList<>();
      for (String member : level) {
        String filter = LdapEscaping.format(_groupSearchFilter, escapedName, LdapEscaping.filterValue(member));
        for (SearchResult group : search(context, _groupSearchBase, filter, SearchControls.SUBTREE_SCOPE,
            new String[]{_groupNameAttribute}, 0)) {
          String groupDn = group.getNameInNamespace();
          if (seen.add(groupDn)) {
            Attribute groupName = group.getAttributes().get(_groupNameAttribute);
            groups.add(groupName(groupName != null && groupName.get() != null ? groupName.get().toString()
                : rdnValue(groupDn)));
            next.add(groupDn);
          }
        }
      }
      level = next;
    }
  }

  private String groupName(String name) {
    return _groupNameLowercase ? name.trim().toLowerCase(Locale.ROOT) : name.trim();
  }

  /// The value of the first RDN of a DN, e.g. `analysts` for `cn=analysts,ou=groups,dc=example,dc=com`.
  static String rdnValue(String dn)
      throws InvalidNameException {
    LdapName name = new LdapName(dn);
    return name.size() == 0 ? dn : name.getRdn(name.size() - 1).getValue().toString();
  }

  /// Searches with an open context. Used for the user and, by the group lookup, for the user's groups.
  List<SearchResult> search(LdapContext context, String base, String filter, int scope, String[] attributes,
      long limit)
      throws NamingException {
    SearchControls controls = new SearchControls();
    controls.setSearchScope(scope);
    controls.setReturningAttributes(attributes);
    controls.setCountLimit(limit);
    controls.setTimeLimit(_readTimeoutMs);
    List<SearchResult> results = new ArrayList<>();
    NamingEnumeration<SearchResult> answer = context.search(base, filter, controls);
    try {
      while (answer.hasMore()) {
        results.add(answer.next());
      }
    } catch (PartialResultException e) {
      // Search references the client does not follow (Active Directory returns them for its other partitions on a
      // search from the domain root): the entries returned so far are the complete answer of this server
      if (_followReferrals) {
        throw e;
      }
    } finally {
      answer.close();
    }
    return results;
  }

  private Entry findUser(LdapContext context, String login, String[] attributes)
      throws InvalidCredentialsException, DirectoryUnavailableException {
    String filter = LdapEscaping.format(_userSearchFilter, LdapEscaping.filterValue(login), null);
    List<SearchResult> found;
    try {
      found = search(context, _userSearchBase, filter, _userSearchScope, attributes, 2);
    } catch (javax.naming.SizeLimitExceededException e) {
      throw new InvalidCredentialsException("more than one entry matches the user name");
    } catch (NamingException e) {
      throw unavailable("searching the user", e);
    }
    if (found.isEmpty()) {
      throw new InvalidCredentialsException("no entry matches the user name");
    }
    if (found.size() > 1) {
      throw new InvalidCredentialsException("more than one entry matches the user name");
    }
    return new Entry(found.get(0).getNameInNamespace(), found.get(0).getAttributes());
  }

  /// Refuses the sign-in unless the entry found by search is the account the principal name bound as: the entry's
  /// `userPrincipalName` is the bind name, or the server's "Who am I?" answer (RFC 4532) names the entry, by DN
  /// (`dn:<DN>`) or by account name (`u:<DOMAIN>\<sAMAccountName>`, as Active Directory answers).
  private void confirmBoundAccount(LdapContext context, String bindName, Entry entry)
      throws InvalidCredentialsException, DirectoryUnavailableException {
    String principalName = attribute(entry, USER_PRINCIPAL_NAME);
    if (principalName != null && principalName.equalsIgnoreCase(bindName)) {
      return;
    }
    String authzId = whoAmI(context);
    if (authzId != null) {
      if (authzId.regionMatches(true, 0, "dn:", 0, 3)) {
        if (sameDn(authzId.substring(3).trim(), entry._dn)) {
          return;
        }
      } else if (authzId.regionMatches(true, 0, "u:", 0, 2)) {
        String account = authzId.substring(2).trim();
        String accountName = account.substring(account.lastIndexOf('\\') + 1);
        // Only the account name identifies the entry: an answer that repeats the bind name proves nothing
        String entryAccountName = attribute(entry, ACCOUNT_NAME);
        if (entryAccountName != null && !accountName.isEmpty() && accountName.equalsIgnoreCase(entryAccountName)) {
          return;
        }
      }
    }
    throw new InvalidCredentialsException("the password belongs to " + (authzId != null ? "'" + authzId + "'"
        : "an account the directory does not name") + ", which is not confirmed to be the entry found for the user "
        + "name (" + entry._dn + ")");
  }

  /// The server's answer to "Who am I?" on this connection, or null when it does not support the operation.
  @Nullable
  private static String whoAmI(LdapContext context)
      throws DirectoryUnavailableException {
    try {
      return ((WhoAmIResponse) context.extendedOperation(new WhoAmIRequest()))._authzId;
    } catch (NamingException e) {
      // A server without the operation answers protocolError, which JNDI reports as a CommunicationException
      // without an I/O cause; a lost connection has one
      if (e instanceof ServiceUnavailableException || e.getRootCause() instanceof IOException) {
        throw unavailable("asking the directory which account signed in", e);
      }
      return null;
    }
  }

  private static boolean sameDn(String dn, String other) {
    try {
      return new LdapName(dn).equals(new LdapName(other));
    } catch (InvalidNameException e) {
      return false;
    }
  }

  @Nullable
  private static String attribute(Entry entry, String name)
      throws DirectoryUnavailableException {
    try {
      Attribute attribute = entry._attributes.get(name);
      return attribute != null && attribute.get() != null ? attribute.get().toString().trim() : null;
    } catch (NamingException e) {
      throw unavailable("reading " + name, e);
    }
  }

  /// The "Who am I?" extended operation (RFC 4532): which identity the connection is bound as.
  private static final class WhoAmIRequest implements ExtendedRequest {
    static final String OID = "1.3.6.1.4.1.4203.1.11.3";

    @Override
    public String getID() {
      return OID;
    }

    @Override
    public byte[] getEncodedValue() {
      return null;
    }

    @Override
    public ExtendedResponse createExtendedResponse(String id, byte[] berValue, int offset, int length) {
      return new WhoAmIResponse(berValue == null ? "" : new String(berValue, offset, length, StandardCharsets.UTF_8));
    }
  }

  private static final class WhoAmIResponse implements ExtendedResponse {
    final String _authzId;

    WhoAmIResponse(String authzId) {
      _authzId = authzId;
    }

    @Override
    public String getID() {
      return WhoAmIRequest.OID;
    }

    @Override
    public byte[] getEncodedValue() {
      return _authzId.getBytes(StandardCharsets.UTF_8);
    }
  }

  /// Opens a context bound as the given name, on the first server that answers.
  LdapContext open(String name, char[] password, boolean pooled)
      throws InvalidCredentialsException, DirectoryUnavailableException {
    Hashtable<String, Object> env = new Hashtable<>();
    env.put(Context.INITIAL_CONTEXT_FACTORY, CONTEXT_FACTORY);
    env.put(Context.PROVIDER_URL, String.join(" ", _urls));
    env.put("java.naming.ldap.version", "3");
    env.put(Context.REFERRAL, _followReferrals ? "follow" : "ignore");
    env.put("com.sun.jndi.ldap.connect.timeout", Integer.toString(_connectTimeoutMs));
    env.put("com.sun.jndi.ldap.read.timeout", Integer.toString(_readTimeoutMs));
    // The truststore's factory (#trustScope) for LDAPS connections, and with StartTLS for the connections JNDI opens
    // to follow referrals (see LdapSocketFactory); StartTLS itself gets it when TLS is negotiated
    if ((_ldaps && _sslFactory != null) || _startTls) {
      env.put("java.naming.ldap.factory.socket", LdapSocketFactory.class.getName());
    }
    if (pooled && !_startTls) {
      env.put("com.sun.jndi.ldap.connect.pool", "true");
    }
    if (!_startTls) {
      env.put(Context.SECURITY_AUTHENTICATION, "simple");
      env.put(Context.SECURITY_PRINCIPAL, name);
      env.put(Context.SECURITY_CREDENTIALS, password);
    } else {
      env.put(Context.SECURITY_AUTHENTICATION, "none");
    }
    LdapContext context = null;
    try (LdapSocketFactory.Scope ignored = trustScope()) {
      // StartTLS: the connection to the server is plain until TLS is negotiated over it
      try (LdapSocketFactory.Scope plain = _startTls ? LdapSocketFactory.plainConnections() : () -> { }) {
        context = new InitialLdapContext(env, null);
      }
      if (_startTls) {
        StartTlsResponse tls = (StartTlsResponse) context.extendedOperation(new StartTlsRequest());
        // JNDI's timeouts do not cover the TLS handshake: a server that stalls in it, or answers it slowly, would hold
        // this thread
        LdapSocketFactory handshake = LdapSocketFactory.forStartTls(
            _sslFactory != null ? _sslFactory : (SSLSocketFactory) SSLSocketFactory.getDefault(), _readTimeoutMs);
        IOException failure = null;
        boolean expired;
        try {
          tls.negotiate(handshake);
        } catch (IOException e) {
          failure = e;
        } finally {
          expired = handshake.finish();
        }
        if (expired) {
          failure = new SocketTimeoutException("StartTLS handshake not complete within read.timeout.ms ("
              + _readTimeoutMs + " ms)");
        }
        if (failure != null) {
          CommunicationException failed = new CommunicationException("StartTLS failed: " + failure.getMessage());
          failed.setRootCause(failure);
          throw failed;
        }
        context.addToEnvironment(Context.SECURITY_AUTHENTICATION, "simple");
        context.addToEnvironment(Context.SECURITY_PRINCIPAL, name);
        context.addToEnvironment(Context.SECURITY_CREDENTIALS, password);
        // Binds now, on this connection (inside TLS); a new connection would be opened without it
        context.reconnect(null);
      }
      return context;
    } catch (AuthenticationException e) {
      close(context);
      throw new InvalidCredentialsException("the directory refused the password");
    } catch (NamingException e) {
      close(context);
      throw unavailable("connecting to " + String.join(", ", _urls), e);
    }
  }

  /// Sets the truststore's factory (none: the JVM's default trust store) for the TLS connections JNDI opens in this
  /// thread, also to follow referrals (see [LdapSocketFactory]).
  private LdapSocketFactory.Scope trustScope() {
    return _ldaps || _startTls ? LdapSocketFactory.use(_sslFactory) : () -> { };
  }

  private char[] secret(String alias) {
    return _secrets.resolve(alias);
  }

  private static DirectoryUnavailableException unavailable(String what, NamingException e) {
    return new DirectoryUnavailableException("LDAP directory unavailable (" + what + ": " + reason(e) + ")", e);
  }

  /// Why a connection or a lookup failed, for the log: a TLS failure (untrusted certificate, host name mismatch, empty
  /// trust store) is reported as such, not as an unreachable server, so the trust store can be checked first.
  static String reason(NamingException e) {
    if (cause(e, SocketTimeoutException.class) != null) {
      return "no answer in time (connect.timeout.ms, read.timeout.ms)";
    }
    Throwable tls = tlsCause(e);
    if (tls != null) {
      return "TLS handshake failed: " + rootMessage(tls) + "; check the server certificate and its host name against "
          + "truststore.path (and the trust store's password)";
    }
    return e instanceof CommunicationException || e instanceof ServiceUnavailableException
        ? "server unreachable"
        : e instanceof NameNotFoundException ? "the base DN does not exist or this connection may not read it"
            : e.getClass().getSimpleName();
  }

  @Nullable
  private static Throwable tlsCause(Throwable e) {
    return cause(e, javax.net.ssl.SSLException.class, java.security.cert.CertificateException.class);
  }

  /// The first exception of one of the types in the cause chain of `e` (`e` included).
  @SafeVarargs
  @Nullable
  private static Throwable cause(Throwable e, Class<? extends Throwable>... types) {
    Set<Throwable> seen = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    for (Throwable t = e; t != null && seen.add(t); t = next(t)) {
      for (Class<? extends Throwable> type : types) {
        if (type.isInstance(t)) {
          return t;
        }
      }
    }
    return null;
  }

  @Nullable
  private static Throwable next(Throwable t) {
    // JNDI keeps the underlying exception as the root cause, not always as the cause
    if (t instanceof NamingException && ((NamingException) t).getRootCause() != null) {
      return ((NamingException) t).getRootCause();
    }
    return t.getCause();
  }

  private static String rootMessage(Throwable t) {
    Throwable root = t;
    Set<Throwable> seen = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    while (next(root) != null && seen.add(root)) {
      root = next(root);
    }
    String message = root.getMessage() != null ? root.getMessage() : root.getClass().getSimpleName();
    return message.length() > 200 ? message.substring(0, 200) + "..." : message;
  }

  static void close(@Nullable LdapContext context) {
    if (context != null) {
      try {
        context.close();
      } catch (NamingException e) {
        // nothing to do
      }
    }
  }

  @Nullable
  private static SSLSocketFactory sslFactory(PinotConfiguration config, SecretResolver secrets) {
    String path = trimToNull(config.getProperty("truststore.path"));
    if (path == null) {
      return null;
    }
    String type = config.getProperty("truststore.type", "PKCS12").trim();
    String alias = trimToNull(config.getProperty("truststore.password.alias"));
    try (InputStream in = Files.newInputStream(Paths.get(path))) {
      KeyStore store = KeyStore.getInstance(type);
      store.load(in, alias != null ? secrets.resolve(alias) : null);
      // A PKCS12 trust store read without its password loads without error but without its (encrypted) certificates:
      // every LDAPS handshake would then fail. Refuse to start instead, naming the likely cause.
      boolean trusted = false;
      for (java.util.Enumeration<String> aliases = store.aliases(); aliases.hasMoreElements() && !trusted; ) {
        trusted = store.isCertificateEntry(aliases.nextElement());
      }
      if (!trusted) {
        throw new IllegalArgumentException("LDAP: truststore.path '" + path + "' holds no trusted certificate"
            + (alias == null ? " as read without a password: set truststore.password.alias (its password)"
            : ": check that it holds the directory's CA certificate"));
      }
      TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      trust.init(store);
      SSLContext context = SSLContext.getInstance("TLS");
      context.init(null, trust.getTrustManagers(), null);
      return context.getSocketFactory();
    } catch (IOException | GeneralSecurityException e) {
      throw new IllegalArgumentException("LDAP: cannot load truststore.path '" + path + "': " + e.getMessage(), e);
    }
  }

  /// Fails the start for a DN setting that is not a valid DN, e.g. one changed by the configuration's list handling.
  private static void checkDn(String key, @Nullable String value) {
    if (value == null) {
      return;
    }
    try {
      LdapName name = new LdapName(value);
      for (javax.naming.ldap.Rdn rdn : name.getRdns()) {
        if (rdn.getType().trim().isEmpty()) {
          throw new InvalidNameException("empty attribute type");
        }
      }
    } catch (InvalidNameException | IllegalArgumentException e) {
      throw new IllegalArgumentException("LDAP: " + key + " '" + value + "' is not a valid DN (" + e.getMessage()
          + "). Pinot's configuration reads ',' as a list separator and drops the backslash of '\\,': write a comma "
          + "inside a value as \\2C, e.g. CN=Doe\\2C John");
    }
  }

  @Nullable
  static String trimToNull(@Nullable String value) {
    return value == null || value.trim().isEmpty() ? null : value.trim();
  }
}
