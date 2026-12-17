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
package org.apache.pinot.plugin.auth.samples;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.annotation.Nullable;
import org.apache.pinot.plugin.auth.samples.support.HttpCalls;
import org.apache.pinot.plugin.auth.samples.support.Json;
import org.apache.pinot.plugin.auth.samples.support.JsonMapping;
import org.apache.pinot.plugin.auth.spi.AuthMethod;
import org.apache.pinot.plugin.auth.spi.AuthenticationException;
import org.apache.pinot.plugin.auth.spi.HandlerContext;
import org.apache.pinot.plugin.auth.spi.OAuthTokenHandler;
import org.apache.pinot.plugin.auth.spi.TokenIdentity;
import org.apache.pinot.spi.env.PinotConfiguration;


/// Sample handler for Google **access tokens** (`ya29.…`). These are opaque, so they cannot be checked with keys
/// like Google ID tokens (use the built-in `google` handler type for those); this handler asks Google's token-info
/// endpoint instead. It also shows the pattern for any provider whose tokens are opaque and that offers a
/// token-info / introspection call.
///
/// A token is accepted when the token-info answer is 2xx and:
/// - its `aud` or `azp` is one of `client.ids` (tokens issued to other applications are refused);
/// - `expires_in` is positive;
/// - it carries an `email` with `email_verified` true (the token must have been granted the `email` scope);
/// - with `hosted.domain`, the account is managed by that Google Workspace domain: its `hd` value equals
///   `hosted.domain`.
///
/// The e-mail address alone does not prove domain membership: a consumer Google account can be registered with any
/// verified address, including one at your domain, and keeps it after the person leaves. Google's own answer for "is
/// this a Workspace account of that domain" is `hd`, which the token-info answer for an access token does not carry.
/// So with `hosted.domain` the handler makes a second call, to Google's user-info endpoint with the access token, and
/// accepts the token only when that answer has `hd` equal to `hosted.domain`; an account without `hd` (consumer
/// account) is refused. Without `hosted.domain` there is no second call and any verified Google account of your
/// clients is accepted: restrict users with authorization rules then.
///
/// The user is the email; scopes come from `scope`. Google reports no groups: map groups with identity mapping.
///
/// Settings: `client.ids` (required, comma list), `hosted.domain`, `token.pattern` (default `ya29\..+`; other tokens
/// return `null`), `tokeninfo.url` (default `https://oauth2.googleapis.com/tokeninfo`), `userinfo.url` (default
/// `https://openidconnect.googleapis.com/v1/userinfo`, called only with `hosted.domain`), `http.timeout.ms` (3000).
/// Thread-safe after [#init].
public class GoogleTokenHandler implements OAuthTokenHandler {
  public static final String DEFAULT_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo";
  public static final String DEFAULT_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo";

  private String _name;
  private String _challenge;
  private Clock _clock;
  private HttpCalls _http;
  private Set<String> _clientIds;
  @Nullable
  private String _hostedDomain;
  private Pattern _tokenPattern;
  private String _tokenInfoUrl;
  private String _userInfoUrl;

  @Override
  public void init(HandlerContext context) {
    PinotConfiguration config = context.getConfig();
    _name = context.getName();
    _clock = context.getClock();
    _challenge = AuthenticationException.challengeFor(AuthMethod.OAUTH2) + ", error=\"invalid_token\"";
    _http = new HttpCalls(Duration.ofMillis(config.getProperty("http.timeout.ms", 3000L)));
    _clientIds = CustomIdpTokenHandler.csv(CustomIdpTokenHandler.required(config, "client.ids"));
    String domain = CustomIdpTokenHandler.optional(config, "hosted.domain");
    _hostedDomain = domain == null ? null : domain.toLowerCase(Locale.ROOT);
    _tokenPattern = Pattern.compile(config.getProperty("token.pattern", "ya29\\..+"));
    _tokenInfoUrl = config.getProperty("tokeninfo.url", DEFAULT_TOKENINFO_URL).trim();
    _userInfoUrl = config.getProperty("userinfo.url", DEFAULT_USERINFO_URL).trim();
  }

  @Nullable
  @Override
  public TokenIdentity validate(String token) {
    if (!_tokenPattern.matcher(token).matches()) {
      return null;
    }
    Map<String, Object> info = call("token-info", () ->
        // POST keeps the token out of URLs and access logs
        _http.postForm(_tokenInfoUrl, Collections.singletonMap("access_token", token), Collections.emptyMap()));
    String audience = JsonMapping.getString(info, "aud");
    String authorizedParty = JsonMapping.getString(info, "azp");
    if (!_clientIds.contains(audience) && !_clientIds.contains(authorizedParty)) {
      throw reject("issued to another application");
    }
    Long expiresIn = JsonMapping.getLong(info, "expires_in");
    if (expiresIn == null || expiresIn <= 0) {
      throw reject("expired");
    }
    String email = JsonMapping.getString(info, "email");
    if (email == null || !"true".equals(JsonMapping.getString(info, "email_verified"))) {
      throw reject("no verified email (grant the email scope)");
    }
    String hostedDomain = null;
    if (_hostedDomain != null) {
      // Domain membership is hd (set only for Workspace accounts), never the e-mail suffix; token-info has no hd
      Map<String, Object> userInfo = call("user-info", () -> _http.get(_userInfoUrl,
          Collections.singletonMap("Authorization", "Bearer " + token)));
      hostedDomain = JsonMapping.getString(userInfo, "hd");
      if (hostedDomain == null || !_hostedDomain.equals(hostedDomain.trim().toLowerCase(Locale.ROOT))) {
        throw reject("not a Google Workspace account of the " + _hostedDomain + " domain");
      }
    }
    Map<String, Object> attributes = new LinkedHashMap<>(info);
    if (hostedDomain != null) {
      attributes.put("hd", hostedDomain);
    }
    attributes.put("handler", _name);
    return new TokenIdentity(email, Collections.emptySet(), JsonMapping.getStrings(info, "scope"),
        _clock.instant().plusSeconds(expiresIn), "https://accounts.google.com", attributes);
  }

  /// One call to Google: 400 / 401 means the token is bad, any other non-2xx answer or a failure means Google is
  /// unavailable; both refuse the request.
  private Map<String, Object> call(String call, GoogleCall request) {
    HttpCalls.Response response;
    try {
      response = request.send();
    } catch (IOException | RuntimeException e) {
      throw new AuthenticationException("Identity provider unavailable for " + _name + ": " + call + " call failed",
          _challenge, e);
    }
    if (response.getStatus() == 400 || response.getStatus() == 401) {
      // Google answers 400 / 401 invalid_token for expired, revoked or malformed tokens
      throw reject("rejected by Google (" + call + " call answered " + response.getStatus() + ")");
    }
    if (!response.isOk()) {
      throw new AuthenticationException("Identity provider unavailable for " + _name + ": " + call + " call answered "
          + response.getStatus(), _challenge);
    }
    try {
      return Json.parseObject(response.getBody());
    } catch (IllegalArgumentException e) {
      throw new AuthenticationException("Identity provider unavailable for " + _name + ": " + call + " answer is not "
          + "JSON", _challenge);
    }
  }

  @FunctionalInterface
  private interface GoogleCall {
    HttpCalls.Response send()
        throws IOException;
  }

  private AuthenticationException reject(String reason) {
    return new AuthenticationException("Invalid token (" + _name + "): " + reason, _challenge);
  }
}
