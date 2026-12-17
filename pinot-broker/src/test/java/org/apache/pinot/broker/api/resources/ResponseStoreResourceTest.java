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
package org.apache.pinot.broker.api.resources;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.ws.rs.WebApplicationException;
import javax.ws.rs.container.AsyncResponse;
import javax.ws.rs.core.HttpHeaders;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.UriInfo;
import org.apache.pinot.broker.api.AccessControl;
import org.apache.pinot.broker.api.HttpRequesterIdentity;
import org.apache.pinot.broker.broker.AccessControlFactory;
import org.apache.pinot.broker.broker.BasicAuthAccessControlFactory;
import org.apache.pinot.common.auth.BasicAuthTokenUtils;
import org.apache.pinot.common.cursors.AbstractResponseStore;
import org.apache.pinot.common.metrics.BrokerMetrics;
import org.apache.pinot.common.response.CursorResponse;
import org.apache.pinot.common.response.broker.CursorResponseNative;
import org.apache.pinot.core.auth.Actions;
import org.apache.pinot.core.auth.FineGrainedAuthUtils;
import org.apache.pinot.core.auth.ManualAuthorization;
import org.apache.pinot.core.auth.TargetType;
import org.apache.pinot.spi.auth.TableAuthorizationResult;
import org.apache.pinot.spi.auth.broker.RequesterIdentity;
import org.apache.pinot.spi.env.PinotConfiguration;
import org.apache.pinot.spi.utils.JsonUtils;
import org.glassfish.grizzly.http.server.Request;
import org.mockito.ArgumentCaptor;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;


/// Stored cursor results are readable only by the principal that ran the query.
public class ResponseStoreResourceTest {
  private static final String OWNED = "owned";
  private static final String UNOWNED = "unowned";

  private AbstractResponseStore _responseStore;
  private ResponseStoreResource _resource;

  /// Access control that names the principal after the bearer token and allows every table.
  private static class NamingAccessControl implements AccessControl {
    @Override
    public TableAuthorizationResult authorize(RequesterIdentity requesterIdentity, Set<String> tables) {
      return TableAuthorizationResult.success();
    }

    /// Only "admin" may delete any stored response.
    @Override
    public boolean hasAccess(HttpHeaders httpHeaders, TargetType targetType, String targetId, String action) {
      return targetType == TargetType.CLUSTER && Actions.Cluster.DELETE_RESPONSE_STORE.equals(action)
          && "Bearer admin".equals(httpHeaders.getHeaderString("authorization"));
    }

    @Override
    public String getPrincipalName(RequesterIdentity requesterIdentity) {
      Collection<String> tokens = ((HttpRequesterIdentity) requesterIdentity).getHttpHeaders().get("authorization");
      return tokens.isEmpty() ? null : tokens.iterator().next().substring("Bearer ".length());
    }
  }

  @BeforeMethod
  public void setUp()
      throws Exception {
    _responseStore = mock(AbstractResponseStore.class);
    when(_responseStore.exists(OWNED)).thenReturn(true);
    when(_responseStore.exists(UNOWNED)).thenReturn(true);
    when(_responseStore.readResponse(OWNED)).thenReturn(storedResponse(OWNED, "alice"));
    when(_responseStore.readResponse(UNOWNED)).thenReturn(storedResponse(UNOWNED, null));
    when(_responseStore.handleCursorRequest(anyString(), anyInt(), anyInt())).thenAnswer(
        invocation -> storedResponse(invocation.getArgument(0), null));

    _resource = new ResponseStoreResource();
    AccessControl accessControl = new NamingAccessControl();
    _resource._accessControlFactory = new AccessControlFactory() {
      @Override
      public AccessControl create() {
        return accessControl;
      }
    };
    setField("_responseStore", _responseStore);
    setField("_brokerMetrics", mock(BrokerMetrics.class));
    setField("_brokerConf", new PinotConfiguration());
  }

  private void setField(String name, Object value)
      throws Exception {
    Field field = ResponseStoreResource.class.getDeclaredField(name);
    field.setAccessible(true);
    field.set(_resource, value);
  }

  private static CursorResponse storedResponse(String requestId, String owner) {
    CursorResponseNative response = new CursorResponseNative();
    response.setRequestId(requestId);
    response.setTablesQueried(Set.of("myTable"));
    response.setRequesterPrincipal(owner);
    return response;
  }

  private static Request request(String user) {
    Request request = mock(Request.class);
    when(request.getHeaderNames()).thenReturn(List.of("authorization"));
    when(request.getHeaders("authorization")).thenReturn(List.of("Bearer " + user));
    when(request.getRequestURL()).thenReturn(new StringBuilder("http://localhost:8099/responseStore"));
    return request;
  }

  private static HttpHeaders headers(String user) {
    HttpHeaders headers = mock(HttpHeaders.class);
    when(headers.getHeaderString("authorization")).thenReturn("Bearer " + user);
    return headers;
  }

  /// Deletes as the broker does: the authentication filter authorizes the endpoint first, unless it authorizes itself.
  private String delete(String requestId, String user)
      throws Exception {
    Method endpoint = ResponseStoreResource.class.getMethod("deleteResponse", String.class, Request.class,
        HttpHeaders.class);
    if (!endpoint.isAnnotationPresent(ManualAuthorization.class)) {
      FineGrainedAuthUtils.validateFineGrainedAuth(endpoint, mock(UriInfo.class), headers(user),
          _resource._accessControlFactory.create());
    }
    return _resource.deleteResponse(requestId, request(user), headers(user));
  }

  private void assertDeleteRefused(String requestId, String user, Response.Status status)
      throws Exception {
    WebApplicationException e = expectThrows(WebApplicationException.class, () -> delete(requestId, user));
    assertEquals(e.getResponse().getStatus(), status.getStatusCode());
    verify(_responseStore, never()).deleteResponse(anyString());
  }

  @Test
  public void testOwnerDeletesStoredResults()
      throws Exception {
    when(_responseStore.deleteResponse(OWNED)).thenReturn(true);
    assertEquals(delete(OWNED, "alice"),
        "Query Results for " + OWNED + " deleted.");
    verify(_responseStore).deleteResponse(OWNED);
  }

  @Test
  public void testOtherUserCannotDelete()
      throws Exception {
    assertDeleteRefused(OWNED, "bob", Response.Status.FORBIDDEN);
  }

  @Test
  public void testResultsWithoutOwnerAreDeletedByAdminOnly()
      throws Exception {
    assertDeleteRefused(UNOWNED, "bob", Response.Status.FORBIDDEN);
    assertDeleteRefused("missing", "bob", Response.Status.NOT_FOUND);
  }

  @Test
  public void testAdminDeletesAnyStoredResults()
      throws Exception {
    when(_responseStore.deleteResponse(anyString())).thenReturn(true);
    delete(OWNED, "admin");
    delete(UNOWNED, "admin");
    verify(_responseStore).deleteResponse(OWNED);
    verify(_responseStore).deleteResponse(UNOWNED);

    when(_responseStore.deleteResponse("missing")).thenReturn(false);
    WebApplicationException e = expectThrows(WebApplicationException.class,
        () -> delete("missing", "admin"));
    assertEquals(e.getResponse().getStatus(), Response.Status.NOT_FOUND.getStatusCode());
  }

  @Test
  public void testOwnerReadsStoredResults()
      throws Exception {
    assertEquals(_resource.getSqlQueryMetadata(OWNED, request("alice")).getRequestId(), OWNED);

    AsyncResponse asyncResponse = mock(AsyncResponse.class);
    _resource.getSqlQueryResult(OWNED, 0, 10, request("alice"), null, asyncResponse);
    ArgumentCaptor<Object> resumed = ArgumentCaptor.forClass(Object.class);
    verify(asyncResponse).resume(resumed.capture());
    assertTrue(resumed.getValue() instanceof Response, String.valueOf(resumed.getValue()));
  }

  @Test
  public void testOtherUserIsRefused() {
    WebApplicationException e =
        expectThrows(WebApplicationException.class, () -> _resource.getSqlQueryMetadata(OWNED, request("bob")));
    assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());

    AsyncResponse asyncResponse = mock(AsyncResponse.class);
    _resource.getSqlQueryResult(OWNED, 0, 10, request("bob"), null, asyncResponse);
    // An error resumes through the Throwable overload
    ArgumentCaptor<Throwable> resumed = ArgumentCaptor.forClass(Throwable.class);
    verify(asyncResponse).resume(resumed.capture());
    assertTrue(resumed.getValue() instanceof WebApplicationException, String.valueOf(resumed.getValue()));
    assertEquals(((WebApplicationException) resumed.getValue()).getResponse().getStatus(),
        Response.Status.FORBIDDEN.getStatusCode());
  }

  @Test
  public void testResultsWithoutOwnerKeepTableCheckOnly()
      throws Exception {
    assertEquals(_resource.getSqlQueryMetadata(UNOWNED, request("bob")).getRequestId(), UNOWNED);
  }

  @Test
  public void testUnknownRequestIsNotFound() {
    WebApplicationException e =
        expectThrows(WebApplicationException.class, () -> _resource.getSqlQueryMetadata("missing", request("bob")));
    assertEquals(e.getResponse().getStatus(), Response.Status.NOT_FOUND.getStatusCode());
  }

  @Test
  public void testOwnerSerialization()
      throws Exception {
    CursorResponse owned = storedResponse(OWNED, "alice");
    String json = JsonUtils.objectToString(owned);
    assertTrue(json.contains("\"requesterPrincipal\":\"alice\""), json);
    assertEquals(JsonUtils.stringToObject(json, CursorResponseNative.class).getRequesterPrincipal(), "alice");

    // Without an owner the field is left out, as before
    String unownedJson = JsonUtils.objectToString(storedResponse(UNOWNED, null));
    assertFalse(unownedJson.contains("requesterPrincipal"), unownedJson);
    assertNull(JsonUtils.stringToObject(unownedJson, CursorResponseNative.class).getRequesterPrincipal());

    // A response written by a broker with fields this one does not know is still readable
    String newerJson = unownedJson.replaceFirst("\\{", "{\"someLaterField\":1,");
    assertSame(JsonUtils.stringToObject(newerJson, CursorResponseNative.class).getClass(),
        CursorResponseNative.class);
  }
  /// With Basic authentication the results are stored with the authenticated user name, as the broker does when it
  /// stores the results of a cursor query, and another user is refused.
  @Test
  public void testBasicAuthOtherUserIsRefused()
      throws Exception {
    AccessControlFactory basic = new BasicAuthAccessControlFactory();
    basic.init(new PinotConfiguration(Map.of("principals", "alice,bob", "principals.alice.password", "alicesecret",
        "principals.bob.password", "bobsecret")));
    _resource._accessControlFactory = basic;

    Request alice = basicRequest("alice", "alicesecret");
    String owner = basic.create().getPrincipalName(PinotClientRequest.makeHttpIdentity(alice));
    when(_responseStore.readResponse(OWNED)).thenReturn(storedResponse(OWNED, owner));

    assertEquals(_resource.getSqlQueryMetadata(OWNED, alice).getRequestId(), OWNED);
    WebApplicationException e = expectThrows(WebApplicationException.class,
        () -> _resource.getSqlQueryMetadata(OWNED, basicRequest("bob", "bobsecret")));
    assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());
  }

  private static Request basicRequest(String user, String password) {
    Request request = mock(Request.class);
    when(request.getHeaderNames()).thenReturn(List.of("authorization"));
    when(request.getHeaders("authorization")).thenReturn(
        List.of(BasicAuthTokenUtils.toBasicAuthToken(user, password)));
    when(request.getRequestURL()).thenReturn(new StringBuilder("http://localhost:8099/responseStore"));
    return request;
  }
  /// With Basic authentication listing every stored response needs READ and deleting another user's needs UPDATE, with
  /// cluster scope.
  @Test
  public void testBasicAuthClusterAccess()
      throws Exception {
    AccessControlFactory basic = new BasicAuthAccessControlFactory();
    basic.init(new PinotConfiguration(Map.of("principals", "admin,alice,bob,carl",
        "principals.admin.password", "adminsecret",
        "principals.alice.password", "alicesecret", "principals.bob.password", "bobsecret",
        "principals.bob.tables", "myTable", "principals.carl.password", "carlsecret",
        "principals.carl.permissions", "read")));
    _resource._accessControlFactory = basic;
    AccessControl accessControl = basic.create();
    String owner = accessControl.getPrincipalName(PinotClientRequest.makeHttpIdentity(basicRequest("alice",
        "alicesecret")));
    when(_responseStore.readResponse(OWNED)).thenReturn(storedResponse(OWNED, owner));
    when(_responseStore.deleteResponse(OWNED)).thenReturn(true);
    Method list = ResponseStoreResource.class.getMethod("getResults", HttpHeaders.class);
    Method delete = ResponseStoreResource.class.getMethod("deleteResponse", String.class, Request.class,
        HttpHeaders.class);

    // bob may query myTable but is not a cluster admin
    HttpHeaders bob = basicHeaders("bob", "bobsecret");
    WebApplicationException e = expectThrows(WebApplicationException.class,
        () -> FineGrainedAuthUtils.validateFineGrainedAuth(list, mock(UriInfo.class), bob, accessControl));
    assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());
    assertTrue(delete.isAnnotationPresent(ManualAuthorization.class));
    e = expectThrows(WebApplicationException.class,
        () -> _resource.deleteResponse(OWNED, basicRequest("bob", "bobsecret"), bob));
    assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());

    // carl may read cluster metadata (the list needs READ) but not delete another user's results (needs UPDATE)
    HttpHeaders carl = basicHeaders("carl", "carlsecret");
    FineGrainedAuthUtils.validateFineGrainedAuth(list, mock(UriInfo.class), carl, accessControl);
    e = expectThrows(WebApplicationException.class,
        () -> _resource.deleteResponse(OWNED, basicRequest("carl", "carlsecret"), carl));
    assertEquals(e.getResponse().getStatus(), Response.Status.FORBIDDEN.getStatusCode());
    verify(_responseStore, never()).deleteResponse(anyString());

    // A principal without permissions list and table restriction is a cluster admin
    HttpHeaders admin = basicHeaders("admin", "adminsecret");
    FineGrainedAuthUtils.validateFineGrainedAuth(list, mock(UriInfo.class), admin, accessControl);
    _resource.deleteResponse(OWNED, basicRequest("admin", "adminsecret"), admin);
    verify(_responseStore).deleteResponse(OWNED);
  }

  private static HttpHeaders basicHeaders(String user, String password) {
    HttpHeaders headers = mock(HttpHeaders.class);
    when(headers.getRequestHeader(HttpHeaders.AUTHORIZATION)).thenReturn(
        List.of(BasicAuthTokenUtils.toBasicAuthToken(user, password)));
    return headers;
  }
}
