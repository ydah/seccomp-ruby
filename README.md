<h1 align="center">seccomp-ruby</h1>

<p align="center">
  <strong>Native CRuby bindings for libseccomp</strong>
</p>

<p align="center">
  <a href="https://rubygems.org/gems/seccomp-ruby"><img src="https://img.shields.io/gem/v/seccomp-ruby?style=flat-square&amp;label=gem&amp;color=319e8c&amp;logo=rubygems&amp;logoColor=white" alt="RubyGems version"></a>
  <a href="https://rubygems.org/gems/seccomp-ruby"><img src="https://img.shields.io/gem/dt/seccomp-ruby?style=flat-square&amp;label=downloads&amp;color=4d69af" alt="Total RubyGems downloads"></a>
  <a href="https://rubygems.org/gems/seccomp-ruby"><img src="https://img.shields.io/badge/Ruby-3.1%2B-cc342d?style=flat-square&amp;logo=ruby&amp;logoColor=white" alt="Ruby &gt;= 3.1.0"></a>
  <a href="https://github.com/ydah/seccomp-ruby/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ydah/seccomp-ruby/ci.yml?style=flat-square&amp;branch=main&amp;label=CI" alt="CI status"></a>
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/license-MIT-356aa0?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://github.com/ydah/seccomp-ruby/actions/workflows/codeql.yml"><img src="https://img.shields.io/github/actions/workflow/status/ydah/seccomp-ruby/codeql.yml?style=flat-square&amp;branch=main&amp;label=CodeQL" alt="CodeQL status"></a>
  <a href="https://github.com/ydah/seccomp-ruby/issues"><img src="https://img.shields.io/github/issues/ydah/seccomp-ruby?style=flat-square&amp;label=issues" alt="Open issues"></a>
  <img src="https://img.shields.io/badge/libseccomp-%3E%3D%202.5-blue.svg" alt="libseccomp Version">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#user-notifications">User Notifications</a> ·
  <a href="#development">Development</a>
</p>

---

seccomp-ruby exposes the [libseccomp](https://github.com/seccomp/libseccomp) C API through
`Seccomp::LowLevel` and provides a Ruby-friendly filter, argument DSL, transaction, and
user-notification API.

> [!WARNING]
> A loaded seccomp filter cannot be removed or relaxed before the process exits. Ruby itself uses
> many system calls; an incomplete allowlist can crash the VM immediately. Always validate a filter
> in a forked child process before using it in production.

## Features

- Low-level libseccomp bindings through `Seccomp::LowLevel`
- Ruby DSL for filters, actions, architectures, and syscall arguments
- PFC and BPF export, including in-memory BPF on supported libseccomp versions
- Transactions and precomputation when supported by the linked library
- User-notification supervision with Ruby IO waiting and timeouts
- Thread synchronization with `tsync`
- RBS signatures for the public API

## Installation

Add the gem to your Gemfile:

```ruby
gem "seccomp-ruby"
```

Then install it:

```sh
bundle install
```

### Requirements

- Linux and CRuby 3.1 or newer
- libseccomp 2.5 or newer and its development headers
- A C compiler

On Debian or Ubuntu:

```sh
sudo apt-get install libseccomp-dev build-essential
bundle install
```

## Quick Start

Construct and inspect filters in the parent process, but load them only after `fork`:

```ruby
require "libseccomp"

filter = Seccomp.filter(default: :kill_process) do
  no_new_privs true
  deny :ptrace, errno: Errno::EPERM
  allow :read, :write, :exit, :exit_group, :rt_sigreturn
end

puts filter.to_pfc
pid = fork do
  filter.load!
  # Run sandboxed work here.
  Process.exit!(0)
end
Process.waitpid(pid)
filter.close
```

### Argument Filtering

Argument comparisons use explicit keywords for masked equality:

```ruby
filter.allow(:openat, filter.arg(2).masked_eq(mask: 0o3, value: 0))
filter.deny(:close, filter.arg(0).eq(2), errno: Errno::EBADF)
```

### Optional APIs

Use `Seccomp.supports?` before calling optional APIs. It checks compile-time availability and the
runtime API level where applicable:

```ruby
filter.transaction { filter.allow(:read) } if Seccomp.supports?(:transaction)
filter.precompute if Seccomp.supports?(:precompute)
notification.add_fd(file) if Seccomp.supports?(:notify_addfd)
```

## User Notifications

`Seccomp::Notifier#receive` integrates with Ruby IO waiting and accepts a timeout. Notification
errors use normal positive errno values at the Ruby boundary:

```ruby
notification.deny(Errno::EPERM) # converted to the kernel's negative errno convention
notification.respond(error: Errno::EPERM) # direct responses use the same conversion
notification.continue!
```

> [!CAUTION]
> Notification arguments may contain pointers into another process. If you read through
> `/proc/<pid>/mem`, call `notification.valid?` again after reading and before responding. This
> reduces, but cannot eliminate, time-of-check/time-of-use races. `continue!` must only be used when
> the target syscall is safe to execute with its current arguments.

libseccomp keeps one notification listener in process-global state. Closing its `Notifier` or
owning `Filter` closes and resets that listener. A second notification filter is rejected while
the listener is active; use one notification supervisor per process.

> [!WARNING]
> A loaded notification filter must allow `close(2)` while its listener is being released. A rule
> that denies or kills `close(2)` can leave the listener open, and a notification rule for
> `close(2)` requires a supervisor to answer during cleanup. This cannot be repaired after the
> irreversible filter is loaded; keep the supervisor running or end the sandbox with
> `Process.exit!`.

If file descriptor 0 is closed when a notification filter is loaded, the gem reserves it with
`/dev/null` and keeps it open after a successful load; closing it afterward could itself be blocked
by the irreversible filter. Filters without notification actions leave file descriptor 0 unchanged.
If a notification load fails after an earlier filter was loaded, the reservation is kept rather than
risk an internal `close(2)` being intercepted. Rolling back a transaction that added a notification
rule requires `Filter#reset` or a new notification rule before loading that filter, due to native
libseccomp state retained by the rejected transaction.

## Thread and Architecture Notes

- `tsync` applies a filter to every thread. Ruby VM threads require syscalls such as `futex`,
  `rt_sigprocmask`, and `membarrier`; blocking them may terminate or deadlock the VM.
- `width: 32` masks comparison values to 32 bits. On 32-bit ABIs, upper halves of 64-bit syscall
  arguments may not be meaningful.
- x32 and x86_64 are distinct architecture tokens.
- `Seccomp.api_level=` changes process-global libseccomp state and should be used once at startup.

## Development

```sh
bundle install
bundle exec rake compile
bundle exec rake spec:unit
bundle exec rake spec:live # all load! calls are fork-isolated
bundle exec rubocop
bundle exec rbs validate
bundle exec yard stats --list-undoc
```

The live suite must run on Linux. In a container, use `--security-opt seccomp=unconfined`.

### Landing page

The GitHub Pages landing page lives in `site/`. Build it with Node.js 24:

```sh
npm --prefix site ci
npm --prefix site run build
python3 -m http.server 8000 --directory site/dist
```

Open http://localhost:8000 to preview it. Edit `site/index.html` and rebuild to see changes.

In the repository's **Settings → Pages**, set **Source** to **GitHub Actions**.
The `GitHub Pages` workflow builds pull requests and deploys changes to `site/` on `main`
to https://ydah.github.io/seccomp-ruby/. It can also be run manually.

## Contributing

Bug reports and pull requests are welcome at https://github.com/ydah/seccomp-ruby.

## License

Released under the [MIT License](LICENSE.txt). This project dynamically links to
[libseccomp](https://github.com/seccomp/libseccomp), which is licensed under LGPL-2.1.
