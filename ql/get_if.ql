/**
 * @id js-qs/if-cond
 * @severity warning
 * @precision low
 * @description Extract if conditions along taint paths to sinks
 * @kind problem
 */

import javascript
import call.call
import util.util

from Source source, IfStmt ifStmt, Function func
where
  func = source.getSink().getEnclosingFunction() and
  ifStmt.getContainer() = func
select ifStmt, "If condition on taint path to $@", source.getSink(), source.getSinkName()
