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
package org.apache.pinot.plugin.auth.oauth2.testhandlers;

import java.time.Instant;
import org.apache.pinot.plugin.auth.spi.AccessToken;
import org.apache.pinot.plugin.auth.spi.HandlerContext;
import org.apache.pinot.plugin.auth.spi.OAuthTokenSource;


/// Custom (`java`) token source used by the tests, packed into a jar at test time: returns the `token` setting, valid
/// for five minutes.
public class ScriptedTokenSource implements OAuthTokenSource {
  private String _token;

  @Override
  public void init(HandlerContext context) {
    _token = context.getConfig().getProperty("token", "scripted");
  }

  @Override
  public AccessToken fetch() {
    return new AccessToken(_token, Instant.now().plusSeconds(300));
  }
}
