package gcp

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"

	"google.golang.org/api/sqladmin/v1"
)

// sqlRequest is a write the fake Cloud SQL Admin API got: its method, the
// path from the project on, and the body.
type sqlRequest struct{ method, path, body string }

// sqlSent returns the writes sent so far, as "METHOD path body".
func (h *gcpHarness) sqlSent() []string {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	var out []string
	for _, r := range h.gce.state().sent {
		out = append(out, r.method+" "+r.path+" "+r.body)
	}
	return out
}

// addSQLDatabases puts databases into an instance of project proj.
func (f *fakeCompute) addSQLDatabases(instance string, dbs ...*sqladmin.Database) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state().sqlDatabases["proj/"+instance] = append(f.state().sqlDatabases["proj/"+instance], dbs...)
}

// handleSQLParts serves what an instance holds: rest are the path elements
// after the project, starting with "instances", <instance>, <what>. It
// reports whether the request was one of those.
func (f *fakeCompute) handleSQLParts(w http.ResponseWriter, r *http.Request, project string, rest []string) bool {
	m := f.state()
	if len(rest) < 3 || rest[0] != "instances" {
		return false
	}
	key := project + "/" + rest[1]
	in := m.sqlInstances[key]
	if in == nil {
		apiError(w, fakeErr{404, "instanceDoesNotExist", "The Cloud SQL instance does not exist."})
		return true
	}
	body, _ := io.ReadAll(r.Body)
	if in.Settings != nil && in.Settings.ActivationPolicy == sqlStopped {
		apiError(w, fakeErr{400, "invalidState", "The instance is not running."})
		return true
	}
	op := func(typ string) {
		op := m.newOp(project)
		op.OperationType, op.TargetId = typ, rest[1]
		m.ops[project+"/"+op.Name].OperationType, m.ops[project+"/"+op.Name].TargetId = typ, rest[1]
		writeJSONStatus(w, 200, op)
	}
	switch what := rest[2]; {
	case what == "databases" && r.Method == http.MethodGet && len(rest) == 3:
		writeJSONStatus(w, 200, &sqladmin.DatabasesListResponse{Items: m.sqlDatabases[key]})
	case what == "databases" && r.Method == http.MethodPost && len(rest) == 3:
		db := &sqladmin.Database{}
		_ = json.Unmarshal(body, db)
		m.sqlDatabases[key] = append(m.sqlDatabases[key], db)
		op("CREATE_DATABASE")
	case what == "databases" && r.Method == http.MethodDelete && len(rest) == 4:
		m.sqlDatabases[key] = slices.DeleteFunc(m.sqlDatabases[key], func(d *sqladmin.Database) bool { return d.Name == rest[3] })
		op("DELETE_DATABASE")
	default:
		return false
	}
	return true
}
