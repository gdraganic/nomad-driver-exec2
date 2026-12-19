# Copyright IBM Corp. 2024, 2026
# SPDX-License-Identifier: MPL-2.0

job "restrict" {
  type = "batch"

  constraint {
    attribute = "${attr.kernel.name}"
    value     = "linux"
  }

  group "group" {
    reschedule {
      attempts  = 0
      unlimited = false
    }

    restart {
      attempts = 0
      mode     = "fail"
    }

    task "probe" {
      driver = "exec2"

      config {
        command = "python3"
        args    = ["${NOMAD_TASK_DIR}/probe.py"]

        restrict_address_families = ["AF_UNIX", "AF_INET"]
        restrict_namespaces       = true
      }

      resources {
        cpu    = 100
        memory = 64
      }

      template {
        destination = "local/probe.py"
        data        = <<EOH
import ctypes, errno, socket

def sock(family, kind):
    try:
        socket.socket(family, kind).close()
        return "ok"
    except OSError as e:
        return errno.errorcode[e.errno]

libc = ctypes.CDLL(None, use_errno=True)
setns = "ok" if libc.setns(-1, 0) == 0 else errno.errorcode[ctypes.get_errno()]

print("inet=" + sock(socket.AF_INET, socket.SOCK_STREAM),
      "netlink=" + sock(socket.AF_NETLINK, socket.SOCK_RAW),
      "setns=" + setns)
EOH
      }
    }
  }
}
