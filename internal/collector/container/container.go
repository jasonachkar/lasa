// Package container interprets hints; it never equates a hint with a verified container boundary.
package container

import "strings"

// Hint inspects cgroup path segments for container runtime scopes/slices without
// falsely matching host daemon unit names such as docker.service or containerd.service.
func Hint(cgroups []string) string {
	for _, g := range cgroups {
		_, cgroupPath, hasSep := strings.Cut(g, ":/")
		if !hasSep {
			cgroupPath = g
		}
		for _, s := range strings.Split(cgroupPath, "/") {
			if s == "" || strings.HasSuffix(s, ".service") {
				continue
			}
			switch {
			case s == "docker" || (strings.HasPrefix(s, "docker-") && strings.HasSuffix(s, ".scope")):
				return "docker"
			case s == "kubepods" || s == "kubepods.slice" || strings.HasPrefix(s, "kubepods-"):
				return "kubepods"
			case s == "containerd" || strings.HasPrefix(s, "cri-containerd-") || strings.HasPrefix(s, "containerd-"):
				return "containerd"
			case s == "libpod" || strings.HasPrefix(s, "libpod-"):
				return "libpod"
			case s == "lxc" || strings.HasPrefix(s, "lxc.payload.") || strings.HasPrefix(s, "lxc-"):
				return "lxc"
			}
		}
	}
	return ""
}
func Service(cgroups []string) string {
	for _, g := range cgroups {
		for _, s := range strings.Split(g, "/") {
			if strings.HasSuffix(s, ".service") && !strings.Contains(s, "@") && len(s) <= 256 {
				return s
			}
		}
	}
	return ""
}
