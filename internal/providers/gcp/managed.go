package gcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/googleapi"

	"github.com/gofika/polyctl/internal/platform"
)

// The managed services (Cloud SQL, Memorystore) are read live, like disks
// and snapshots: they are not kept in the inventory.
//
// Their APIs count each request against a project, the quota project. A
// service account brings its own. The credentials of a person bring the
// project of the OAuth client they logged in with, in which these APIs are
// not enabled: such a request names the project it is about instead
// (asProject), which needs the API enabled there and the permission
// serviceusage.services.use on it.

// managedAPI names the API of a managed service in errors.
type managedAPI struct {
	// name is how Google Cloud calls the API, service the name it is
	// enabled by.
	name, service string
	// perms are examples of the permissions its commands need.
	perms string
}

var (
	apiCloudSQL = managedAPI{name: "Cloud SQL Admin API", service: "sqladmin.googleapis.com",
		perms: "cloudsql.instances.list, cloudsql.instances.get, cloudsql.backupRuns.list, ..."}
	apiMemorystore = managedAPI{name: "Memorystore for Redis API", service: "redis.googleapis.com",
		perms: "redis.instances.list, redis.instances.get, redis.clusters.list, ..."}
)

// quotaProjectHeader names the project a request is counted against.
const quotaProjectHeader = "X-Goog-User-Project"

// headerCall is a generated API call, as far as asProject needs it.
type headerCall interface{ Header() http.Header }

// asProject makes a request of the credentials of a person count against
// the project of c, the one the request is about.
func (c *client) asProject(call headerCall) {
	if c.userCreds {
		call.Header().Set(quotaProjectHeader, c.project)
	}
}

// userCredentials reports whether a credentials file (Application Default
// Credentials) is that of a person: gcloud writes "authorized_user" for
// one, "service_account" and others for the rest.
func userCredentials(file []byte) bool {
	var f struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(file, &f) == nil && f.Type == "authorized_user"
}

// callerAPIOff is the answer that an API is not enabled in the project a
// service account counts its requests against, which says nothing about the
// project that was asked: isAPIDisabled is false for it, so that no list
// takes that project for one that holds nothing.
type callerAPIOff struct{ error }

func (e *callerAPIOff) Unwrap() error { return e.error }

// offHere reports whether ge, the answer that an API is not enabled, is
// about the project of c: always with the credentials of a person, whose
// requests are counted against that project (asProject), and with a
// service account only when the answer names it.
func (c *client) offHere(ge *googleapi.Error) bool {
	if c.userCreds {
		return true
	}
	of := consumerOf(ge)
	if of == c.project || c.cov == nil {
		return of == c.project
	}
	c.cov.listMu.Lock()
	defer c.cov.listMu.Unlock()
	return slices.ContainsFunc(c.cov.visible, func(p *cloudresourcemanager.Project) bool {
		return p.ProjectId == c.project && p.ProjectNumber != 0 && strconv.FormatInt(p.ProjectNumber, 10) == of
	})
}

// offIn names the project ge says an API is not enabled in.
func offIn(ge *googleapi.Error) string {
	if of := consumerOf(ge); of != "" {
		return "project " + of
	}
	return "the project"
}

// consumerRE finds the project in the message of an API that is not
// enabled, "... has not been used in project 123456789012 before ...", or
// of one without billing, "... enable billing on project #123456789012 ...".
var consumerRE = regexp.MustCompile(`\bproject (?:#(\d+)|(\S+) before)\b`)

// consumerOf is the project, by id or number, that ge says the request is
// counted against: the consumer of its google.rpc.ErrorInfo, else the
// project its message names; "" when it names none.
func consumerOf(ge *googleapi.Error) string {
	for _, d := range ge.Details {
		m, _ := d.(map[string]any)
		meta, _ := m["metadata"].(map[string]any)
		if s, _ := meta["consumer"].(string); s != "" {
			return strings.TrimPrefix(s, "projects/")
		}
	}
	if m := consumerRE.FindStringSubmatch(ge.Message); m != nil {
		return m[1] + m[2]
	}
	return ""
}

// managedErr maps an error of a managed service to the platform sentinels:
// 401 and 403 are authentication errors, with what the project lacks (the
// API, the right to count requests against it, a permission), except quota
// errors, which stay general failures; 404 is "not found".
func (c *client) managedErr(api managedAPI, err error) error {
	if err == nil {
		return nil
	}
	var ge *googleapi.Error
	if !errors.As(err, &ge) {
		return mapErr(err)
	}
	if isCapacity(googleReason(err)) || isCapacityMessage(ge.Message) {
		return fmt.Errorf("%w (%s)", err, quotaHint)
	}
	switch ge.Code {
	case http.StatusForbidden:
		switch {
		case isAPIDisabled(err) && !c.offHere(ge):
			return &callerAPIOff{fmt.Errorf("%w: the %s (%s) is not enabled in %s, which the requests of the service account are counted against, or its billing is off: what project %s holds cannot be told. Enable it in Google Cloud under APIs & Services, then run this again: %w",
				platform.ErrUnauthorized, api.name, api.service, offIn(ge), c.project, err)}
		case isAPIDisabled(err):
			return fmt.Errorf("%w: the %s (%s) is not enabled in project %s, or its billing is off: enable it in Google Cloud under APIs & Services, then run this again: %w",
				platform.ErrUnauthorized, api.name, api.service, c.project, err)
		case slices.Contains(append(detailReasons(ge), googleReason(err)), "USER_PROJECT_DENIED"):
			return fmt.Errorf("%w: the login may not count its requests against project %s: it needs the role Service Usage Consumer (serviceusage.services.use) there: %w",
				platform.ErrUnauthorized, c.project, err)
		}
		return fmt.Errorf("%w: the credentials lack a permission of the %s in project %s (%s): %w", platform.ErrUnauthorized, api.name, c.project, api.perms, err)
	}
	return mapErr(err)
}
