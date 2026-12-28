# Source provenance

The MDK policy fixture and convergence port derive from the Marmot Development Kit. The Rust oracle reads its reference module from the supplied local checkout at build time.

MIT License

Copyright (c) 2024-2026 Internet Privacy Foundation

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

The selector build uses Lean 4.33.1 (Apache-2.0) and mimalloc 2.2.3 (MIT).
The Lean toolchain includes third-party notices and GMP. The native runtime is
rebuilt from source without GMP or libuv. Linux executables still use system
glibc. Review the notices and obligations for each linked runtime before
distributing a binary.
