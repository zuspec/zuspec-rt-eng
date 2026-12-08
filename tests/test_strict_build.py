"""The runtime sources compile under the stricter C defaults of newer compilers.

gcc 15 makes int-conversion an error by default; a ``NULL`` initializer for
a ``uint32_t`` array (zbrt_host.c's ``pin_slot``) then breaks every
downstream build of the runtime. Compile each source with those checks as
errors so such a slip fails here first.
"""

import shutil
import subprocess

import pytest

from zuspec.rt.core import build as core_build
from zuspec.rt.core import include_dir as core_include_dir
from zuspec.rt.eng import source_files, include_dir

_STRICT = ["-Werror=int-conversion", "-Werror=incompatible-pointer-types",
           "-Werror=implicit-function-declaration", "-Werror=int-to-pointer-cast"]


@pytest.mark.parametrize("src", list(source_files()),
                         ids=lambda p: str(p).rsplit("/", 1)[-1])
def test_a_runtime_source_compiles_with_strict_conversion_checks(src):
    cc = core_build.default_cc()
    if not shutil.which(cc.split()[0]):
        pytest.skip("no C compiler")
    cmd = cc.split() + ["-fsyntax-only", "-std=gnu11"] + _STRICT + [
        "-I", include_dir(), "-I", core_include_dir(), str(src)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
