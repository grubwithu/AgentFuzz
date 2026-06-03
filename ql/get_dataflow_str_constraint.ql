/**
 * @id js-qs/str-constraint
 * @severity warning
 * @precision low
 * @description Extract string operations on taint paths (dataflow constraints)
 * @kind problem
 */

import javascript
import call.call

from Source source
select source, "Taint path: $@", source.getSink(), source.getPathStr()
