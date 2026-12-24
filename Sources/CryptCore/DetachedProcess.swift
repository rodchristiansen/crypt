/*
 Crypt

 Copyright 2025 The Crypt Project.

 Licensed under the Apache License, Version 2.0 (the "License").
 See LICENSE for the full text.
 */
import Foundation

/// Starts a program in its own session with no input or output, so it keeps
/// running after checkin exits and launchd ends the job. Returns whether it
/// started.
@Sendable
func launchDetached(_ path: String, _ arguments: [String]) -> Bool {
  var attributes: posix_spawnattr_t?
  posix_spawnattr_init(&attributes)
  defer { posix_spawnattr_destroy(&attributes) }
  posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))

  var actions: posix_spawn_file_actions_t?
  posix_spawn_file_actions_init(&actions)
  defer { posix_spawn_file_actions_destroy(&actions) }
  for descriptor: Int32 in 0...2 {
    posix_spawn_file_actions_addopen(&actions, descriptor, "/dev/null", O_RDWR, 0)
  }

  let argv = ([path] + arguments).map { strdup($0) } + [nil]
  let environment = ProcessInfo.processInfo.environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
  defer { (argv + environment).forEach { free($0) } }
  var child = pid_t()
  guard posix_spawn(&child, path, &actions, &attributes, argv, environment) == 0 else { return false }

  // Collect the exit status if this process lives that long.
  DispatchQueue.global(qos: .utility).async { [child] in
    var status: Int32 = 0
    waitpid(child, &status, 0)
  }
  return true
}
