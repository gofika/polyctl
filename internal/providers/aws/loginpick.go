package aws

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
)

// sharedProfile is a profile of the shared AWS files.
type sharedProfile struct {
	name, region string
	// kinds says how it gets credentials: sso, login, role, process, keys.
	kinds []string
}

// sharedFiles are the shared config and credentials files, as the SDK
// finds them (AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE first).
func sharedFiles() (config, credentials string) {
	home, _ := os.UserHomeDir()
	config, credentials = os.Getenv("AWS_CONFIG_FILE"), os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if config == "" && home != "" {
		config = filepath.Join(home, ".aws", "config")
	}
	if credentials == "" && home != "" {
		credentials = filepath.Join(home, ".aws", "credentials")
	}
	return config, credentials
}

// sharedProfiles lists the profiles of the shared AWS files by name: the
// [default] and [profile <name>] sections of the config file and the
// sections of the credentials file. Other sections (sso-session,
// services) are no profiles. Unreadable files list nothing.
func sharedProfiles() []sharedProfile {
	config, credentials := sharedFiles()
	byName := map[string]*sharedProfile{}
	get := func(name string) *sharedProfile {
		p := byName[name]
		if p == nil {
			p = &sharedProfile{name: name}
			byName[name] = p
		}
		return p
	}
	addKind := func(p *sharedProfile, k string) {
		for _, have := range p.kinds {
			if have == k {
				return
			}
		}
		p.kinds = append(p.kinds, k)
	}
	read := func(path string, isConfig bool) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		var cur *sharedProfile
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				sec := strings.TrimSpace(line[1 : len(line)-1])
				cur = nil
				switch {
				case sec == "default":
					cur = get(sec)
				case isConfig && strings.HasPrefix(sec, "profile "):
					cur = get(strings.TrimSpace(strings.TrimPrefix(sec, "profile ")))
				case !isConfig && sec != "":
					cur = get(sec)
				}
				continue
			}
			if cur == nil {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch k, v = strings.TrimSpace(k), strings.TrimSpace(v); k {
			case "region":
				if isConfig {
					cur.region = v
				}
			case "sso_session", "sso_start_url":
				addKind(cur, "sso")
			case "login_session":
				addKind(cur, "login")
			case "role_arn":
				addKind(cur, "role")
			case "credential_process":
				addKind(cur, "process")
			case "aws_access_key_id":
				addKind(cur, "keys")
			}
		}
	}
	read(config, true)
	read(credentials, false)
	out := make([]sharedProfile, 0, len(byName))
	for _, p := range byName {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// homeCandidates are the AWS profiles a profile login tries, in order, for
// the profile it checks the credentials with and opens its client with:
// the one stored by an earlier login, then "default", then the others of
// the shared files by name. Shared files without a profile are an error
// naming them.
func homeCandidates(prev string) ([]string, error) {
	profiles := sharedProfiles()
	if len(profiles) == 0 {
		config, credentials := sharedFiles()
		return nil, fmt.Errorf("%w: no AWS profile in %s or %s: create one with `aws login` (the AWS console), `aws configure` (an access key) or `aws configure sso` (IAM Identity Center), or log in with another method", platform.ErrNotFound, config, credentials)
	}
	var out []string
	add := func(name string) {
		for _, p := range profiles {
			if p.name == name && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	add(prev)
	add("default")
	for _, p := range profiles {
		add(p.name)
	}
	return out, nil
}
