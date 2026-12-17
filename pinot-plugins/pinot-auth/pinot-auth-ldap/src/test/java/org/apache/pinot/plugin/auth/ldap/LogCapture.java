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

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;


/// Captures what a class logs at INFO and above, as `<LEVEL> <message>` lines, until closed. Not thread-safe to open
/// and close; the captured lines may be read while other threads log.
final class LogCapture implements AutoCloseable {
  final List<String> _lines = new CopyOnWriteArrayList<>();
  private final Logger _logger;
  private final Level _level;
  private final AbstractAppender _appender =
      new AbstractAppender("ldap-log-capture", null, null, true, Property.EMPTY_ARRAY) {
        @Override
        public void append(LogEvent event) {
          _lines.add(event.getLevel() + " " + event.getMessage().getFormattedMessage());
        }
      };

  LogCapture(Class<?> source) {
    _logger = (Logger) LogManager.getLogger(source);
    _level = _logger.getLevel();
    _appender.start();
    _logger.addAppender(_appender);
    _logger.setLevel(Level.INFO);
  }

  long count(String text) {
    return _lines.stream().filter(line -> line.contains(text)).count();
  }

  @Override
  public void close() {
    _logger.removeAppender(_appender);
    _logger.setLevel(_level);
    _appender.stop();
  }
}
