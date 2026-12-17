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
import java.net.InetAddress;
import java.net.Socket;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.annotation.Nullable;
import javax.net.SocketFactory;
import javax.net.ssl.SSLSocketFactory;


/// The socket factory of the directory's connections with LDAPS and with StartTLS. JNDI accepts only a class name
/// (`java.naming.ldap.factory.socket`) and calls its static `getDefault()` whenever it opens a connection, in the
/// thread that runs the operation: when a context is created, and also later, inside a search or a read, when it
/// follows a referral to another server (`referral=follow`). [LdapDirectory] therefore sets the factory of its
/// truststore for the calling thread ([#use]; none: the JVM's default trust store) for as long as it works with its
/// contexts (it opens and closes them within one sign-in), and restores what was set before when done, so several
/// authenticators (or tests) with different truststores do not interfere and nothing stays set on the thread
/// afterwards.
///
/// JNDI uses the factory for every connection of a context and of the referral contexts created from it, whatever the
/// scheme of their URL. With StartTLS the connection to the configured server must be plain (TLS is layered over it
/// by the StartTLS negotiation): [LdapDirectory] opens it within [#plainConnections], where `getDefault()` gives
/// plain sockets. Connections JNDI opens later to follow referrals get TLS sockets checked against the truststore:
/// an `ldaps://` referral works as with LDAPS, and an `ldap://` referral fails instead of sending the password in
/// clear text (JNDI never negotiates StartTLS on a referral).
///
/// Host name verification stays on: JNDI sets the `LDAPS` endpoint identification on the TLS sockets it gets from
/// here.
///
/// StartTLS: [#forStartTls] gives the factory `StartTlsResponse.negotiate` layers TLS over the open connection with.
/// JNDI's connect and read timeouts do not cover that handshake (it reads the socket directly, in the calling thread),
/// so this factory bounds it twice: each read with a socket read timeout, and the whole handshake with a deadline
/// that closes the socket when it passes (a server sending one byte at a time never lets a single read time out).
/// [#finish] cancels the deadline and puts the socket's own timeout back after the handshake, for JNDI's reader
/// thread, which waits on the socket for as long as the connection is open.
public final class LdapSocketFactory extends SSLSocketFactory {
  private static final ThreadLocal<SSLSocketFactory> CURRENT = new ThreadLocal<>();
  /// Set while the plain connection of a StartTLS context is opened (see [#plainConnections])
  private static final ThreadLocal<Boolean> PLAIN = new ThreadLocal<>();
  /// Closes the sockets of StartTLS handshakes that run past their deadline
  private static final ScheduledThreadPoolExecutor DEADLINES = new ScheduledThreadPoolExecutor(1, task -> {
    Thread thread = new Thread(task, "ldap-starttls-deadline");
    thread.setDaemon(true);
    return thread;
  });

  static {
    DEADLINES.setRemoveOnCancelPolicy(true);
  }

  private final SSLSocketFactory _delegate;
  /// StartTLS only: time limit of each read and of the whole handshake, in milliseconds (0: none)
  private final int _handshakeTimeoutMs;
  /// StartTLS only: the plain socket TLS was layered over, and its read timeout before the handshake
  @Nullable
  private Socket _layered;
  private int _layeredTimeoutMs;
  /// StartTLS only: closes the plain socket when the handshake runs past its time limit
  @Nullable
  private ScheduledFuture<?> _deadline;

  private LdapSocketFactory(SSLSocketFactory delegate, int handshakeTimeoutMs) {
    _delegate = delegate;
    _handshakeTimeoutMs = handshakeTimeoutMs;
  }

  /// Called by JNDI.
  public static SocketFactory getDefault() {
    if (PLAIN.get() != null) {
      return SocketFactory.getDefault();
    }
    SSLSocketFactory current = CURRENT.get();
    return new LdapSocketFactory(current != null ? current : (SSLSocketFactory) SSLSocketFactory.getDefault(), 0);
  }

  /// A factory for one StartTLS negotiation: the TLS handshake over the connection's socket must complete within
  /// `handshakeTimeoutMs` (0: no limit), counted from its start: a read that waits longer fails with a
  /// `SocketTimeoutException`, and when the whole handshake takes longer the connection's socket is closed. Call
  /// [#finish] after the negotiation, whatever its outcome.
  static LdapSocketFactory forStartTls(SSLSocketFactory delegate, int handshakeTimeoutMs) {
    return new LdapSocketFactory(delegate, handshakeTimeoutMs);
  }

  /// After a StartTLS negotiation: stops the deadline and gives the connection's socket its read timeout from before
  /// the handshake. Returns true when the deadline passed (the socket is then closed, or being closed): the handshake
  /// failed, also if it seemed to complete.
  boolean finish() {
    ScheduledFuture<?> deadline = _deadline;
    // Not cancelled: the deadline task ran or is running, and closes the socket
    boolean expired = deadline != null && !deadline.cancel(false);
    Socket layered = _layered;
    if (!expired && layered != null && !layered.isClosed()) {
      try {
        layered.setSoTimeout(_layeredTimeoutMs);
      } catch (IOException e) {
        // The socket is broken: the connection fails on its next use
      }
    }
    return expired;
  }

  /// Makes `factory` (null: the JVM's default) the one JNDI gets on this thread until the returned scope is closed,
  /// which restores the factory set before (scopes nest).
  static Scope use(@Nullable SSLSocketFactory factory) {
    return set(CURRENT, factory);
  }

  /// Until the returned scope is closed, JNDI gets plain sockets on this thread: for the connection of a StartTLS
  /// context to the configured server, before TLS is negotiated over it.
  static Scope plainConnections() {
    return set(PLAIN, Boolean.TRUE);
  }

  private static <T> Scope set(ThreadLocal<T> local, @Nullable T value) {
    T previous = local.get();
    local.set(value);
    return () -> {
      if (previous != null) {
        local.set(previous);
      } else {
        local.remove();
      }
    };
  }

  /// See [#use].
  interface Scope extends AutoCloseable {
    @Override
    void close();
  }

  private static void closeQuietly(Socket socket) {
    try {
      socket.close();
    } catch (IOException e) {
      // closed anyway
    }
  }

  @Override
  public String[] getDefaultCipherSuites() {
    return _delegate.getDefaultCipherSuites();
  }

  @Override
  public String[] getSupportedCipherSuites() {
    return _delegate.getSupportedCipherSuites();
  }

  @Override
  public Socket createSocket()
      throws IOException {
    return _delegate.createSocket();
  }

  @Override
  public Socket createSocket(Socket socket, String host, int port, boolean autoClose)
      throws IOException {
    if (_handshakeTimeoutMs > 0) {
      // The TLS layer reads the plain socket: its read timeout bounds each read of the handshake, and closing it ends
      // a handshake that runs past the deadline
      _layeredTimeoutMs = socket.getSoTimeout();
      _layered = socket;
      socket.setSoTimeout(_handshakeTimeoutMs);
      _deadline = DEADLINES.schedule(() -> closeQuietly(socket), _handshakeTimeoutMs, TimeUnit.MILLISECONDS);
    }
    return _delegate.createSocket(socket, host, port, autoClose);
  }

  @Override
  public Socket createSocket(String host, int port)
      throws IOException {
    return _delegate.createSocket(host, port);
  }

  @Override
  public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
      throws IOException {
    return _delegate.createSocket(host, port, localHost, localPort);
  }

  @Override
  public Socket createSocket(InetAddress host, int port)
      throws IOException {
    return _delegate.createSocket(host, port);
  }

  @Override
  public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
      throws IOException {
    return _delegate.createSocket(address, port, localAddress, localPort);
  }
}
