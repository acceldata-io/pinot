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
package org.apache.pinot.segment.local.utils;

import java.io.IOException;
import javax.annotation.Nullable;
import org.apache.pinot.common.auth.AuthProviderUtils;
import org.apache.pinot.common.exception.HttpErrorStatusException;
import org.apache.pinot.spi.auth.AuthProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/// Bounded credential renewal for the controller requests of an ingestion job (segment push and consistent push).
/// When the controller answers 401 (e.g. an OAuth 2.0 token revoked before its expiry) and the job's auth provider
/// can renew its credential, the rejected credential is dropped and the request is sent once more, with the new one.
/// At most one extra request; a provider that cannot renew (a fixed token, no `authConfig`) fails on the first 401.
final class ControllerCredentialRenewal {
  private static final Logger LOGGER = LoggerFactory.getLogger(ControllerCredentialRenewal.class);

  private ControllerCredentialRenewal() {
  }

  /// One request to the controller. It must take the credential from the provider each time it is sent, so that the
  /// second attempt carries the renewed one. `E` covers requests that declare a broader exception.
  @FunctionalInterface
  interface ControllerRequest<T, E extends Exception> {
    T send()
        throws IOException, HttpErrorStatusException, E;
  }

  /// Sends the request; on a 401 that the provider answers by renewing its credential, sends it once more.
  static <T, E extends Exception> T send(@Nullable AuthProvider authProvider, ControllerRequest<T, E> request)
      throws IOException, HttpErrorStatusException, E {
    try {
      return request.send();
    } catch (Exception e) {
      if (!AuthProviderUtils.onUnauthorized(authProvider, e)) {
        throw e;
      }
      LOGGER.warn("Controller rejected the job's credential (401), retrying once with a renewed credential");
      return request.send();
    }
  }
}
