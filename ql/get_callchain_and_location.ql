/**
 * @id js-qs/caller
 * @severity warning
 * @precision low
 * @description Extract call chains and sink locations for AgentFuzz
 * @kind problem
 */

import javascript
import call.call
import util.util

from Source source
select source, "$@", "$@", source.getPathStr()
