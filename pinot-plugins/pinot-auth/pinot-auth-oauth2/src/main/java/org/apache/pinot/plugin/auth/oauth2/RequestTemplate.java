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

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;


/// A configured text with `${name}` placeholders, rendered for one call with each value encoded for where it sits:
/// URL component, form field, JSON string content, or header value (line breaks refused). Placeholders are checked
/// against the allowed names when the template is created, so a typo fails the start, not a request. Immutable.
final class RequestTemplate {
  /// How placeholder values are encoded.
  enum Encoding {
    URL, FORM, JSON, HEADER, TEXT
  }

  private static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([^}]+)}");
  static final String SECRET_PREFIX = "secret:";

  private final Encoding _encoding;
  /// The template parsed once: literal text as [String], placeholders as [Placeholder] holding the normalised key
  /// that both the start-up secret resolution and the rendering use.
  private final List<Object> _parts = new ArrayList<>();

  /// A `${...}` placeholder, by its normalised key: the trimmed name, or `secret:<trimmed alias>`.
  private static final class Placeholder {
    final String _key;

    Placeholder(String key) {
      _key = key;
    }
  }

  /// @param allowed placeholder names that may appear; `${secret:<alias>}` is always allowed
  /// @throws IllegalArgumentException for an unknown placeholder or a secret placeholder without an alias
  RequestTemplate(String template, Encoding encoding, Set<String> allowed, String what) {
    _encoding = encoding;
    Matcher matcher = PLACEHOLDER.matcher(template);
    int last = 0;
    while (matcher.find()) {
      if (matcher.start() > last) {
        _parts.add(template.substring(last, matcher.start()));
      }
      _parts.add(new Placeholder(key(matcher.group(1), allowed, what)));
      last = matcher.end();
    }
    if (last < template.length()) {
      _parts.add(template.substring(last));
    }
  }

  /// The normalised key of a placeholder: `secret:<alias>` with the alias trimmed (so `${secret: a}` and
  /// `${secret:a}` name the same secret), or the trimmed name, which must be allowed.
  private static String key(String placeholder, Set<String> allowed, String what) {
    String name = placeholder.trim();
    if (name.startsWith(SECRET_PREFIX)) {
      String alias = name.substring(SECRET_PREFIX.length()).trim();
      if (alias.isEmpty()) {
        throw new IllegalArgumentException(what + ": placeholder ${" + name + "} names no secret alias");
      }
      return secretKey(alias);
    }
    if (!allowed.contains(name)) {
      throw new IllegalArgumentException(what + ": unknown placeholder ${" + name + "}; allowed: " + allowed
          + " and ${secret:<alias>}");
    }
    return name;
  }

  /// The key under which [#render] looks up the value of `${secret:<alias>}`.
  static String secretKey(String alias) {
    return SECRET_PREFIX + alias;
  }

  /// Aliases of the `${secret:<alias>}` placeholders (trimmed), so they can be resolved once at start; put each
  /// resolved value under [#secretKey].
  List<String> secretAliases() {
    Set<String> aliases = new LinkedHashSet<>();
    for (Object part : _parts) {
      if (part instanceof Placeholder && ((Placeholder) part)._key.startsWith(SECRET_PREFIX)) {
        aliases.add(((Placeholder) part)._key.substring(SECRET_PREFIX.length()));
      }
    }
    return new ArrayList<>(aliases);
  }

  /// @param values placeholder values by normalised key; [#secretKey] entries included
  /// @throws IllegalStateException if a placeholder has no value: a request is never sent with a value left out
  String render(Map<String, String> values) {
    StringBuilder sb = new StringBuilder();
    for (Object part : _parts) {
      if (part instanceof Placeholder) {
        String key = ((Placeholder) part)._key;
        String value = values.get(key);
        if (value == null) {
          throw new IllegalStateException("No value for placeholder ${" + key + "}");
        }
        sb.append(encode(value));
      } else {
        sb.append((String) part);
      }
    }
    return sb.toString();
  }

  private String encode(String value) {
    switch (_encoding) {
      case URL:
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
      case FORM:
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
      case JSON:
        StringBuilder sb = new StringBuilder();
        for (char c : value.toCharArray()) {
          if (c == '"' || c == '\\') {
            sb.append('\\').append(c);
          } else if (c < 0x20) {
            sb.append(String.format("\\u%04x", (int) c));
          } else {
            sb.append(c);
          }
        }
        return sb.toString();
      case HEADER:
        if (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0) {
          throw new IllegalArgumentException("Line break in a header value");
        }
        return value;
      default:
        return value;
    }
  }

  static Set<String> names(String... names) {
    Set<String> set = new LinkedHashSet<>();
    Collections.addAll(set, names);
    return set;
  }
}
