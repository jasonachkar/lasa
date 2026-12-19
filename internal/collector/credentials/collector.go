//go:build linux

// Package credentials implements privacy-preserving credential-exposure posture
// checks using file ownership and permission metadata ONLY.
//
// SECURITY INVARIANT: This collector NEVER reads, parses, logs, hashes, or
// exports private keys, tokens, password files, or credential contents.
package credentials

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type StatFunc func(rel string) (os.FileInfo, error)

type Collector struct {
	Root     linux.Reader
	RootPath string
	Stat     StatFunc
	HostID   string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "credentials",
		Version:  "1",
		Features: []string{"tls-key-perms", "cloud-cred-perms", "kubeconfig-perms", "ssh-user-key-perms", "coredump-exposure"},
	}
}

func (c Collector) stat(rel string) (os.FileInfo, error) {
	if c.Stat != nil {
		return c.Stat(rel)
	}
	root := c.RootPath
	if root == "" {
		root = "/"
	}
	return os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("credentials", "metadata-only credential and private-key permission posture (zero secret reads)")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "credentials", st, at))
	}

	// 1. System TLS private key directories (/etc/ssl/private, /etc/pki/tls/private, /etc/kubernetes/pki)
	unsafeTLSKeys := []string{}
	tlsKeyDirs := []string{"etc/ssl/private", "etc/pki/tls/private", "etc/kubernetes/pki"}
	for _, dir := range tlsKeyDirs {
		b.Coverage.Attempted++
		names, _, err := c.Root.Names(dir, 128)
		if err != nil {
			b.Coverage.Successful++
			continue
		}
		b.Coverage.Successful++
		sort.Strings(names)
		for _, n := range names {
			low := strings.ToLower(n)
			if !strings.HasSuffix(low, ".key") && !strings.HasSuffix(low, ".pem") && !strings.Contains(low, "privkey") {
				continue
			}
			if strings.HasSuffix(low, ".crt") || strings.HasSuffix(low, ".pub") || strings.Contains(low, "cert") {
				continue
			}
			rel := dir + "/" + n
			if fi, serr := c.stat(rel); serr == nil && fi.Mode().IsRegular() {
				if fi.Mode().Perm()&0o007 != 0 || fi.Mode().Perm()&0o020 != 0 {
					unsafeTLSKeys = append(unsafeTLSKeys, fmt.Sprintf("/%s(%04o)", rel, fi.Mode().Perm()))
				}
			}
		}
	}
	fact("cred.unsafe_tls_private_keys", strconv.Itoa(len(unsafeTLSKeys)), "/etc/ssl/private", domain.Observed)
	if len(unsafeTLSKeys) > 0 {
		fact("cred.unsafe_tls_private_keys_detail", strings.Join(capList(unsafeTLSKeys, 10), ","), "/etc/ssl/private", domain.Observed)
	}

	// 2. System kubeconfigs & root credential artifacts (stat ONLY!)
	sysCredPaths := []string{
		"etc/kubernetes/admin.conf",
		"etc/kubernetes/kubelet.conf",
		"etc/rancher/k3s/k3s.yaml",
		"root/.kube/config",
		"root/.aws/credentials",
		"root/.docker/config.json",
		"root/.netrc",
	}
	unsafeSysCreds := []string{}
	for _, rel := range sysCredPaths {
		if fi, serr := c.stat(rel); serr == nil && fi.Mode().IsRegular() {
			if fi.Mode().Perm()&0o077 != 0 {
				unsafeSysCreds = append(unsafeSysCreds, fmt.Sprintf("/%s(%04o)", rel, fi.Mode().Perm()))
			}
		}
	}

	// 3. User home credential files (bounded up to 64 home directories; stat ONLY — NEVER read file contents!)
	unsafeUserCreds := []string{}
	if homes, _, err := c.Root.Names("home", 64); err == nil {
		sort.Strings(homes)
		userRelFiles := []string{
			".aws/credentials",
			".azure/accessTokens.json",
			".config/gcloud/credentials.db",
			".kube/config",
			".docker/config.json",
			".git-credentials",
			".netrc",
			".pgpass",
			".ssh/id_rsa",
			".ssh/id_ed25519",
			".ssh/id_ecdsa",
		}
		for _, user := range homes {
			for _, sub := range userRelFiles {
				rel := "home/" + user + "/" + sub
				if fi, serr := c.stat(rel); serr == nil && fi.Mode().IsRegular() {
					// Must not be group- or world-accessible (0600 or 0400)
					if fi.Mode().Perm()&0o077 != 0 {
						unsafeUserCreds = append(unsafeUserCreds, fmt.Sprintf("/%s(%04o)", rel, fi.Mode().Perm()))
					}
				}
			}
		}
	}
	allUnsafeCreds := append(unsafeSysCreds, unsafeUserCreds...)
	sort.Strings(allUnsafeCreds)
	fact("cred.unsafe_secret_file_perms", strconv.Itoa(len(allUnsafeCreds)), "/home", domain.Observed)
	if len(allUnsafeCreds) > 0 {
		fact("cred.unsafe_secret_file_perms_detail", strings.Join(capList(allUnsafeCreds, 10), ","), "/home", domain.Observed)
	}

	// 4. Core dump storage exposure (/var/lib/systemd/coredump, /var/crash)
	worldReadableCores := 0
	for _, dir := range []string{"var/lib/systemd/coredump", "var/crash"} {
		if names, _, err := c.Root.Names(dir, 64); err == nil {
			for _, n := range names {
				if fi, serr := c.stat(dir + "/" + n); serr == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o004 != 0 {
					worldReadableCores++
				}
			}
		}
	}
	fact("cred.world_readable_coredumps", strconv.Itoa(worldReadableCores), "/var/lib/systemd/coredump", domain.Observed)

	return b
}

func capList(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}
