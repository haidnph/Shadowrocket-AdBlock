# Third-party notices

This repository converts supported host records from the sources listed below into exact-host blocking rules. It does not include their original full files. Each generated rule remains an exact hostname match; the conversion does not expand it to a domain suffix.

## AdAway hosts

Source: <https://adaway.org/hosts.txt>

The source identifies its license as Creative Commons Attribution 3.0 (CC BY 3.0): <https://creativecommons.org/licenses/by/3.0/>. The source is used in both Standard and Aggressive profiles. Supported host records are converted to exact `DOMAIN,hostname,REJECT` rules, deduplicated, and filtered against this repository's protected-domain entries.

## BigDargon hostsVN

Source: <https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts>
Project: <https://github.com/bigdargon/hostsVN>

Copyright (c) 2026 BigDargon

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

hostsVN is included in the Aggressive profile only. Supported host records are converted to exact `DOMAIN,hostname,REJECT` rules, deduplicated, and filtered against this repository's protected-domain entries.

## Shadowrocket rule format

The module and generated files are project outputs. Public examples of Shadowrocket modules use `RULE-SET`; no upstream source file or third-party module body was copied into this repository.
