package orchestra

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"time"
)

type Run struct {
	ID        string          `json:"id"`
	Tenant    string          `json:"tenant_id"`
	Workflow  string          `json:"workflow"`
	Params    json.RawMessage `json:"params"`
	State     string          `json:"state"`
	Step      int             `json:"step"`
	Error     string          `json:"error"`
	CreatedBy string          `json:"created_by"`
	CreatedAt int64           `json:"created_at"`
	UpdatedAt int64           `json:"updated_at"`
}

type Task struct {
	ID          string          `json:"id"`
	RunID       string          `json:"run_id"`
	Tenant      string          `json:"tenant_id"`
	Step        int             `json:"step"`
	Name        string          `json:"name"`
	Argv        []string        `json:"argv"`
	Labels      []string        `json:"labels"`
	State       string          `json:"state"`
	Attempt     int             `json:"attempt"`
	MaxAttempts int             `json:"max_attempts"`
	Timeout     time.Duration   `json:"-"`
	AgentID     string          `json:"agent_id,omitempty"`
	LeaseUntil  int64           `json:"lease_until,omitempty"`
	Deadline    int64           `json:"deadline,omitempty"`
	NotBefore   int64           `json:"not_before"`
	ExitCode    *int            `json:"exit_code,omitempty"`
	Output      json.RawMessage `json:"output,omitempty"`
	StderrTail  string          `json:"stderr_tail,omitempty"`
	Error       string          `json:"error,omitempty"`
	CreatedAt   int64           `json:"created_at"`
	UpdatedAt   int64           `json:"updated_at"`
}

type Approval struct {
	ID          string `json:"id"`
	RunID       string `json:"run_id"`
	Tenant      string `json:"tenant_id"`
	Step        int    `json:"step"`
	Reason      string `json:"reason"`
	State       string `json:"state"`
	RequestedBy string `json:"requested_by"`
	DecidedBy   string `json:"decided_by,omitempty"`
	DecidedAt   int64  `json:"decided_at,omitempty"`
	Note        string `json:"note,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type Outcome struct {
	ExitCode   int             `json:"exit_code"`
	Output     json.RawMessage `json:"output"`
	StderrTail string          `json:"stderr_tail"`
	Error      string          `json:"error"`
	Transient  bool            `json:"transient"`
}

func (e *Engine) enter(tx *sql.Tx, runID string, step int) error {
	var tenant, workflow string
	if err := tx.QueryRow("SELECT tenant_id, workflow FROM runs WHERE id=?", runID).Scan(&tenant, &workflow); err != nil {
		return err
	}
	w := Workflows[workflow]
	now := e.now()
	if step >= len(w.Steps) {
		if _, err := tx.Exec("UPDATE runs SET state='succeeded', step=?, updated_at=? WHERE id=?", step, now, runID); err != nil {
			return err
		}
		return e.event(tx, tenant, "run.succeeded", map[string]any{"run_id": runID})
	}
	s := w.Steps[step]
	if s.Kind == StepApproval {
		id, err := newID("ap_")
		if err != nil {
			return err
		}
		requestedBy, err := principalActor(runID, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO approvals
			(id,run_id,tenant_id,step,reason,state,requested_by,decided_by,decided_at,note,created_at,expires_at)
			VALUES (?,?,?,?,?,'pending',?,NULL,NULL,'',?,?)`,
			id, runID, tenant, step, s.Reason, requestedBy, now, now+int64(e.ApprovalTTL.Seconds())); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE runs SET state='waiting_approval', step=?, updated_at=? WHERE id=?", step, now, runID); err != nil {
			return err
		}
		if err := e.event(tx, tenant, "run.waiting_approval", map[string]any{"run_id": runID, "approval_id": id}); err != nil {
			return err
		}
		return e.event(tx, tenant, "approval.requested", map[string]any{"approval_id": id, "run_id": runID})
	}

	var paramsText string
	var runLabelsText string
	if err := tx.QueryRow("SELECT params FROM runs WHERE id=?", runID).Scan(&paramsText); err != nil {
		return err
	}
	var p Params
	if err := json.Unmarshal([]byte(paramsText), &p); err != nil {
		return err
	}
	argv, err := s.Build(p)
	if err != nil {
		return err
	}
	if err := CheckArgv(argv); err != nil {
		return err
	}
	b, err := json.Marshal(argv)
	if err != nil {
		return err
	}
	taskID, err := newID("task_")
	if err != nil {
		return err
	}
	labels := joinLabels(p.Labels)
	runLabelsText = labels
	if _, err := tx.Exec(`INSERT INTO tasks
		(id,run_id,tenant_id,step,name,argv,labels,state,attempt,max_attempts,timeout_s,not_before,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,'queued',0,?,?,?, ?,?)`,
		taskID, runID, tenant, step, s.Name, string(b), runLabelsText, s.MaxAttempts, int64(s.Timeout.Seconds()),
		now, now, now); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE runs SET state='running', step=?, updated_at=? WHERE id=?", step, now, runID); err != nil {
		return err
	}
	if err := e.event(tx, tenant, "task.queued", map[string]any{"task_id": taskID, "run_id": runID, "name": s.Name}); err != nil {
		return err
	}
	return nil
}

func principalActor(runID string, tx *sql.Tx) (string, error) {
	var actor string
	err := tx.QueryRow("SELECT created_by FROM runs WHERE id=?", runID).Scan(&actor)
	return actor, err
}

func (e *Engine) CreateRun(p Principal, workflow string, rawParams json.RawMessage, idemKey string) (Run, bool, error) {
	if err := mustBe(p, RoleOperator); err != nil {
		return Run{}, false, err
	}
	w, params, err := ParseParams(workflow, rawParams)
	if err != nil {
		return Run{}, false, refuse(400, "SOLUTION: correct the run parameters; %v", err)
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return Run{}, false, fmt.Errorf("encode run parameters: %w", err)
	}
	var out Run
	created := false
	err = e.tx(func(tx *sql.Tx) error {
		if idemKey != "" {
			var paramsText string
			err := tx.QueryRow(`SELECT id,tenant_id,workflow,params,state,step,error,created_by,created_at,updated_at
				FROM runs WHERE tenant_id=? AND idem_key=?`, p.Tenant, idemKey).Scan(
				&out.ID, &out.Tenant, &out.Workflow, &paramsText, &out.State, &out.Step, &out.Error,
				&out.CreatedBy, &out.CreatedAt, &out.UpdatedAt)
			if err == nil {
				out.Params = json.RawMessage(paramsText)
				return nil
			}
			if err != sql.ErrNoRows {
				return err
			}
		}
		id, err := newID("run_")
		if err != nil {
			return err
		}
		now := e.now()
		_, err = tx.Exec(`INSERT INTO runs
			(id,tenant_id,workflow,params,state,step,error,created_by,idem_key,created_at,updated_at)
			VALUES (?,?,?,?, 'running',0,'',?, ?,?,?)`,
			id, p.Tenant, w.Name, string(paramsJSON), p.Actor, nilIfEmpty(idemKey), now, now)
		if err != nil {
			return err
		}
		if err := e.enter(tx, id, 0); err != nil {
			return err
		}
		out = Run{ID: id, Tenant: p.Tenant, Workflow: w.Name, Params: paramsJSON, State: "running", Step: 0,
			CreatedBy: p.Actor, CreatedAt: now, UpdatedAt: now}
		if err := e.event(tx, p.Tenant, "run.created", map[string]any{"run_id": id, "workflow": w.Name}); err != nil {
			return err
		}
		if err := e.audit(tx, p.Tenant, p.Actor, "run.created", id, map[string]any{"workflow": w.Name}); err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		return Run{}, false, err
	}
	return out, created, nil
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func subset(labels, agentLabels []string) bool {
	have := map[string]bool{}
	for _, l := range agentLabels {
		have[l] = true
	}
	for _, l := range labels {
		if !have[l] {
			return false
		}
	}
	return true
}

func (e *Engine) Claim(agentID string) (*Task, error) {
	if agentID == "" {
		return nil, refuse(400, "agent id is required")
	}
	var task *Task
	now := e.now()
	err := e.tx(func(tx *sql.Tx) error {
		var tenant, labels string
		var revoked int
		err := tx.QueryRow("SELECT tenant_id,labels,revoked FROM agents WHERE id=?", agentID).Scan(&tenant, &labels, &revoked)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revoked != 0 {
			return refuse(401, "SOLUTION: this agent is revoked")
		}
		agentLabels := splitLabels(labels)
		rows, err := tx.Query(`SELECT id,run_id,tenant_id,step,name,argv,labels,state,attempt,max_attempts,timeout_s,
			lease_until,deadline,not_before,created_at,updated_at
			FROM tasks WHERE tenant_id=? AND state='queued' AND not_before<=? ORDER BY created_at,id LIMIT 100`,
			tenant, now)
		if err != nil {
			return err
		}
		var found *Task
		for rows.Next() {
			var t Task
			var argv, labelsText string
			var timeout int64
			var leaseUntil, deadline sql.NullInt64
			if err := rows.Scan(&t.ID, &t.RunID, &t.Tenant, &t.Step, &t.Name, &argv, &labelsText, &t.State,
				&t.Attempt, &t.MaxAttempts, &timeout, &leaseUntil, &deadline, &t.NotBefore, &t.CreatedAt, &t.UpdatedAt); err != nil {
				return err
			}
			if leaseUntil.Valid {
				t.LeaseUntil = leaseUntil.Int64
			}
			if deadline.Valid {
				t.Deadline = deadline.Int64
			}
			t.Labels = splitLabels(labelsText)
			if err := json.Unmarshal([]byte(argv), &t.Argv); err != nil {
				return err
			}
			t.Timeout = time.Duration(timeout) * time.Second
			if subset(t.Labels, agentLabels) {
				found = &t
				break
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if found == nil {
			task = nil
			return nil
		}
		attempt := found.Attempt + 1
		leaseUntil := now + int64(e.Lease.Seconds())
		deadline := now + int64(found.Timeout.Seconds()) + 60
		if _, err := tx.Exec(`UPDATE tasks SET state='leased',agent_id=?,attempt=?,lease_until=?,deadline=?,
			updated_at=? WHERE id=? AND state='queued'`,
			agentID, attempt, leaseUntil, deadline, now, found.ID); err != nil {
			return err
		}
		found.State, found.Attempt, found.AgentID = "leased", attempt, agentID
		found.LeaseUntil, found.Deadline, found.UpdatedAt = leaseUntil, deadline, now
		if err := e.event(tx, tenant, "task.leased", map[string]any{"task_id": found.ID, "run_id": found.RunID, "agent_id": agentID}); err != nil {
			return err
		}
		task = found
		return nil
	})
	return task, err
}

func (e *Engine) Heartbeat(agentID, taskID string) (bool, error) {
	var cancelled bool
	err := e.tx(func(tx *sql.Tx) error {
		var holding, runID, tenant, state, taskState string
		var deadline, lease sql.NullInt64
		err := tx.QueryRow(`SELECT agent_id,run_id,tenant_id,state,lease_until,deadline FROM tasks WHERE id=?`, taskID).
			Scan(&holding, &runID, &tenant, &taskState, &lease, &deadline)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if holding != agentID {
			return refuse(409, "SOLUTION: this task is no longer held by this agent")
		}
		if taskState != "leased" {
			return refuse(409, "SOLUTION: this task no longer has an active lease")
		}
		if err := tx.QueryRow("SELECT state FROM runs WHERE id=?", runID).Scan(&state); err != nil {
			return err
		}
		cancelled = state == "cancelled"
		now := e.now()
		if (lease.Valid && now >= lease.Int64) || (deadline.Valid && now >= deadline.Int64) {
			return refuse(409, "SOLUTION: this task lease has expired")
		}
		leaseUntil := now + int64(e.Lease.Seconds())
		if lease.Valid && leaseUntil < lease.Int64 {
			leaseUntil = lease.Int64
		}
		if deadline.Valid && leaseUntil > deadline.Int64 {
			leaseUntil = deadline.Int64
		}
		if _, err := tx.Exec("UPDATE tasks SET lease_until=?,updated_at=? WHERE id=? AND state='leased' AND agent_id=?",
			leaseUntil, now, taskID, agentID); err != nil {
			return err
		}
		return nil
	})
	return cancelled, err
}

func sizeOK(out Outcome) error {
	if len(out.Output) > 4<<20 {
		return refuse(413, "SOLUTION: task output exceeds 4 MiB")
	}
	if len(out.StderrTail) > 64<<10 {
		return refuse(413, "SOLUTION: task stderr exceeds 64 KiB")
	}
	return nil
}

func (e *Engine) Complete(agentID, taskID string, out Outcome) error {
	if err := sizeOK(out); err != nil {
		return err
	}
	return e.tx(func(tx *sql.Tx) error {
		var holding, runID, tenant, taskState, runState string
		var step, attempt, maxAttempts, timeoutS int
		var lease, deadline sql.NullInt64
		err := tx.QueryRow(`SELECT agent_id,run_id,tenant_id,state,step,attempt,max_attempts,timeout_s,lease_until,deadline
			FROM tasks WHERE id=?`, taskID).Scan(&holding, &runID, &tenant, &taskState, &step,
			&attempt, &maxAttempts, &timeoutS, &lease, &deadline)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if holding != agentID || taskState != "leased" {
			return refuse(409, "SOLUTION: task lease belongs to another agent or lease was lost")
		}
		if err := tx.QueryRow("SELECT state FROM runs WHERE id=?", runID).Scan(&runState); err != nil {
			return err
		}
		now := e.now()
		if runState != "cancelled" && ((lease.Valid && now >= lease.Int64) || (deadline.Valid && now >= deadline.Int64)) {
			return refuse(409, "SOLUTION: this task lease has expired")
		}
		if runState == "cancelled" {
			if _, err := tx.Exec("UPDATE tasks SET state='cancelled',updated_at=? WHERE id=?", now, taskID); err != nil {
				return err
			}
			return e.event(tx, tenant, "task.failed", map[string]any{"task_id": taskID, "run_id": runID, "reason": "run cancelled"})
		}
		outputJSON, marshalErr := json.Marshal(out.Output)
		success := !out.Transient && out.Error == "" && out.ExitCode == 0
		if marshalErr != nil && !success {
			return refuse(400, "SOLUTION: task output is not valid JSON")
		}
		if success {
			var require string
			var workflow string
			if err := tx.QueryRow("SELECT workflow FROM runs WHERE id=?", runID).Scan(&workflow); err != nil {
				return err
			}
			w := Workflows[workflow]
			if step >= 0 && step < len(w.Steps) {
				require = w.Steps[step].Require
			}
			if require != "" {
				var obj map[string]json.RawMessage
				if marshalErr != nil || json.Unmarshal(out.Output, &obj) != nil {
					return e.failRunTask(tx, runID, taskID, tenant, fmt.Sprintf("gate %s not true", require), out, now)
				}
				var ok bool
				if raw, exists := obj[require]; exists {
					_ = json.Unmarshal(raw, &ok)
				}
				if !ok {
					return e.failRunTask(tx, runID, taskID, tenant, fmt.Sprintf("gate %s not true", require), out, now)
				}
			}
			if marshalErr != nil {
				return refuse(400, "SOLUTION: task output is not valid JSON")
			}
			if _, err := tx.Exec(`UPDATE tasks SET state='succeeded',exit_code=?,output=?,stderr_tail=?,error='',updated_at=? WHERE id=?`,
				out.ExitCode, string(outputJSON), out.StderrTail, now, taskID); err != nil {
				return err
			}
			if err := e.event(tx, tenant, "task.succeeded", map[string]any{"task_id": taskID, "run_id": runID}); err != nil {
				return err
			}
			return e.enter(tx, runID, step+1)
		}
		if out.Transient && attempt < maxAttempts {
			return e.retryTask(tx, runID, taskID, tenant, attempt, "transient failure", out, now)
		}
		reason := "task failed"
		if out.Error != "" {
			reason = out.Error
		} else if out.ExitCode != 0 {
			reason = fmt.Sprintf("exit code %d", out.ExitCode)
		}
		return e.failRunTask(tx, runID, taskID, tenant, reason, out, now)
	})
}

func (e *Engine) retryTask(tx *sql.Tx, runID, taskID, tenant string, attempt int, reason string, out Outcome, now int64) error {
	delay := 5 * time.Second * time.Duration(1<<attempt)
	if delay > 5*time.Minute {
		delay = 5 * time.Minute
	}
	jitter := time.Duration(rand.Int63n(int64(delay/5)+1) - int64(delay/10))
	notBefore := now + int64((delay + jitter).Seconds())
	if notBefore < now {
		notBefore = now
	}
	if _, err := tx.Exec(`UPDATE tasks SET state='queued',agent_id=NULL,lease_until=NULL,deadline=NULL,not_before=?,
		exit_code=?,output=?,stderr_tail=?,error=?,updated_at=? WHERE id=?`,
		notBefore, out.ExitCode, string(out.Output), out.StderrTail, reason, now, taskID); err != nil {
		return err
	}
	if err := e.event(tx, tenant, "task.retry", map[string]any{"task_id": taskID, "run_id": runID, "attempt": attempt, "not_before": notBefore}); err != nil {
		return err
	}
	return e.audit(tx, tenant, "agent", "task.retry", taskID, map[string]any{"reason": reason, "attempt": attempt})
}

func (e *Engine) failRunTask(tx *sql.Tx, runID, taskID, tenant, reason string, out Outcome, now int64) error {
	if _, err := tx.Exec(`UPDATE tasks SET state='failed',exit_code=?,output=?,stderr_tail=?,error=?,updated_at=? WHERE id=?`,
		out.ExitCode, string(out.Output), out.StderrTail, reason, now, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE runs SET state='failed',error=?,updated_at=? WHERE id=?", reason, now, runID); err != nil {
		return err
	}
	if err := e.event(tx, tenant, "task.failed", map[string]any{"task_id": taskID, "run_id": runID, "reason": reason}); err != nil {
		return err
	}
	return e.event(tx, tenant, "run.failed", map[string]any{"run_id": runID, "reason": reason})
}

func (e *Engine) Decide(p Principal, approvalID string, approve bool, note string) error {
	if err := mustBe(p, RoleApprover); err != nil {
		return err
	}
	return e.tx(func(tx *sql.Tx) error {
		var runID, tenant, state string
		var step int
		err := tx.QueryRow(`SELECT run_id,tenant_id,state,step FROM approvals WHERE id=?`, approvalID).
			Scan(&runID, &tenant, &state, &step)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if tenant != p.Tenant {
			return ErrNotFound
		}
		if state != "pending" {
			return refuse(409, "SOLUTION: approval has already been decided")
		}
		now := e.now()
		if approve {
			if _, err := tx.Exec(`UPDATE approvals SET state='approved',decided_by=?,decided_at=?,note=? WHERE id=?`,
				p.Actor, now, note, approvalID); err != nil {
				return err
			}
			if err := e.event(tx, tenant, "approval.decided", map[string]any{"approval_id": approvalID, "approved": true, "by": p.Actor}); err != nil {
				return err
			}
			return e.enter(tx, runID, step+1)
		}
		reason := fmt.Sprintf("rejected by %s: %s", p.Actor, note)
		if _, err := tx.Exec(`UPDATE approvals SET state='rejected',decided_by=?,decided_at=?,note=? WHERE id=?`,
			p.Actor, now, note, approvalID); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE runs SET state='failed',error=?,updated_at=? WHERE id=?", reason, now, runID); err != nil {
			return err
		}
		if err := e.event(tx, tenant, "approval.decided", map[string]any{"approval_id": approvalID, "approved": false, "by": p.Actor}); err != nil {
			return err
		}
		return e.event(tx, tenant, "run.failed", map[string]any{"run_id": runID, "reason": reason})
	})
}

func (e *Engine) Cancel(p Principal, runID string) error {
	if err := mustBe(p, RoleOperator); err != nil {
		return err
	}
	return e.tx(func(tx *sql.Tx) error {
		var tenant, state string
		err := tx.QueryRow("SELECT tenant_id,state FROM runs WHERE id=?", runID).Scan(&tenant, &state)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if tenant != p.Tenant {
			return ErrNotFound
		}
		if state == "succeeded" || state == "failed" || state == "cancelled" {
			return refuse(409, "SOLUTION: this run is already final")
		}
		now := e.now()
		if _, err := tx.Exec("UPDATE approvals SET state='cancelled' WHERE run_id=? AND state='pending'", runID); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE tasks SET state='cancelled',updated_at=? WHERE run_id=? AND state='queued'", now, runID); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE runs SET state='cancelled',updated_at=? WHERE id=?", now, runID); err != nil {
			return err
		}
		if err := e.event(tx, tenant, "run.cancelled", map[string]any{"run_id": runID, "by": p.Actor}); err != nil {
			return err
		}
		return e.audit(tx, tenant, p.Actor, "run.cancelled", runID, nil)
	})
}

func (e *Engine) Reap() error {
	return e.tx(func(tx *sql.Tx) error {
		now := e.now()
		rows, err := tx.Query(`SELECT id,run_id,tenant_id,attempt,max_attempts,lease_until,deadline
			FROM tasks WHERE state='leased'`)
		if err != nil {
			return err
		}
		type expiredTask struct {
			id, runID, tenant, reason string
			attempt, maxAttempts      int
		}
		var expired []expiredTask
		for rows.Next() {
			var x expiredTask
			var lease, deadline sql.NullInt64
			if err := rows.Scan(&x.id, &x.runID, &x.tenant, &x.attempt, &x.maxAttempts, &lease, &deadline); err != nil {
				rows.Close()
				return err
			}
			if deadline.Valid && now >= deadline.Int64 {
				x.reason = "deadline passed"
			} else if lease.Valid && now >= lease.Int64 {
				x.reason = "lease lost"
			}
			if x.reason != "" {
				expired = append(expired, x)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, x := range expired {
			var runState string
			if err := tx.QueryRow("SELECT state FROM runs WHERE id=?", x.runID).Scan(&runState); err != nil {
				return err
			}
			if runState == "cancelled" {
				if _, err := tx.Exec("UPDATE tasks SET state='cancelled',updated_at=? WHERE id=?", now, x.id); err != nil {
					return err
				}
				if err := e.event(tx, x.tenant, "task.failed", map[string]any{
					"task_id": x.id, "run_id": x.runID, "reason": "run cancelled",
				}); err != nil {
					return err
				}
				continue
			}
			if x.reason == "lease lost" && x.attempt < x.maxAttempts {
				out := Outcome{Transient: true, Error: "lease lost"}
				if err := e.retryTask(tx, x.runID, x.id, x.tenant, x.attempt, "lease lost", out, now); err != nil {
					return err
				}
				continue
			}
			out := Outcome{Transient: x.reason == "lease lost", Error: x.reason}
			if err := e.failRunTask(tx, x.runID, x.id, x.tenant, x.reason, out, now); err != nil {
				return err
			}
		}

		aRows, err := tx.Query(`SELECT id,run_id,tenant_id FROM approvals WHERE state='pending' AND expires_at<=?`, now)
		if err != nil {
			return err
		}
		type expiredApproval struct{ id, runID, tenant string }
		var approvals []expiredApproval
		for aRows.Next() {
			var a expiredApproval
			if err := aRows.Scan(&a.id, &a.runID, &a.tenant); err != nil {
				aRows.Close()
				return err
			}
			approvals = append(approvals, a)
		}
		if err := aRows.Close(); err != nil {
			return err
		}
		for _, a := range approvals {
			if _, err := tx.Exec("UPDATE approvals SET state='expired' WHERE id=? AND state='pending'", a.id); err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE runs SET state='failed',error='approval expired',updated_at=? WHERE id=?", now, a.runID); err != nil {
				return err
			}
			if err := e.event(tx, a.tenant, "approval.expired", map[string]any{"approval_id": a.id, "run_id": a.runID}); err != nil {
				return err
			}
			if err := e.event(tx, a.tenant, "run.failed", map[string]any{"run_id": a.runID, "reason": "approval expired"}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (e *Engine) requeueHeld(tx *sql.Tx, tenant, agentID string) (int, error) {
	rows, err := tx.Query("SELECT id,run_id,attempt,max_attempts FROM tasks WHERE tenant_id=? AND agent_id=? AND state='leased'", tenant, agentID)
	if err != nil {
		return 0, err
	}
	var ids []struct {
		id, runID            string
		attempt, maxAttempts int
	}
	for rows.Next() {
		var x struct {
			id, runID            string
			attempt, maxAttempts int
		}
		if err := rows.Scan(&x.id, &x.runID, &x.attempt, &x.maxAttempts); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, x)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	now := e.now()
	for _, x := range ids {
		if x.attempt >= x.maxAttempts {
			out := Outcome{Transient: false, Error: "agent revoked"}
			if err := e.failRunTask(tx, x.runID, x.id, tenant, "max attempts reached after agent revoked", out, now); err != nil {
				return 0, err
			}
			continue
		}
		delay := 5 * time.Second * time.Duration(1<<x.attempt)
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		notBefore := now + int64(delay.Seconds())
		if _, err := tx.Exec(`UPDATE tasks SET state='queued',agent_id=NULL,lease_until=NULL,deadline=NULL,not_before=?,error='lease lost',updated_at=? WHERE id=?`,
			notBefore, now, x.id); err != nil {
			return 0, err
		}
		if err := e.event(tx, tenant, "task.retry", map[string]any{"task_id": x.id, "run_id": x.runID, "attempt": x.attempt, "reason": "agent revoked"}); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func (e *Engine) GetRun(p Principal, runID string) (Run, error) {
	if err := mustBe(p, RoleViewer); err != nil {
		return Run{}, err
	}
	var r Run
	var params string
	err := e.db.QueryRow(`SELECT id,tenant_id,workflow,params,state,step,error,created_by,created_at,updated_at
		FROM runs WHERE id=? AND tenant_id=?`, runID, p.Tenant).Scan(
		&r.ID, &r.Tenant, &r.Workflow, &params, &r.State, &r.Step, &r.Error, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	r.Params = json.RawMessage(params)
	if err == sql.ErrNoRows {
		return Run{}, ErrNotFound
	}
	return r, err
}

func parseCursor(cursor string) (int64, string, error) {
	if cursor == "" {
		return 0, "", nil
	}
	parts := strings.SplitN(cursor, "|", 2)
	if len(parts) != 2 {
		return 0, "", refuse(400, "invalid cursor")
	}
	at, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, "", refuse(400, "invalid cursor")
	}
	return at, parts[1], nil
}

func (e *Engine) ListRuns(p Principal, cursor string, limit int) ([]Run, string, error) {
	if err := mustBe(p, RoleViewer); err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 100 {
		limit = 100
	}
	at, id, err := parseCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	var rows *sql.Rows
	if cursor == "" {
		rows, err = e.db.Query(`SELECT id,tenant_id,workflow,params,state,step,error,created_by,created_at,updated_at
			FROM runs WHERE tenant_id=? ORDER BY created_at DESC,id DESC LIMIT ?`, p.Tenant, limit)
	} else {
		rows, err = e.db.Query(`SELECT id,tenant_id,workflow,params,state,step,error,created_by,created_at,updated_at
			FROM runs WHERE tenant_id=? AND (created_at<? OR (created_at=? AND id<?))
			ORDER BY created_at DESC,id DESC LIMIT ?`, p.Tenant, at, at, id, limit)
	}
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []Run{}
	var last Run
	for rows.Next() {
		r, err := scanRows(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, r)
		last = r
	}
	next := ""
	if len(out) == limit {
		next = fmt.Sprintf("%d|%s", last.CreatedAt, last.ID)
	}
	return out, next, rows.Err()
}

func scanRows(rows *sql.Rows) (Run, error) {
	var r Run
	var params string
	err := rows.Scan(&r.ID, &r.Tenant, &r.Workflow, &params, &r.State, &r.Step, &r.Error, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	r.Params = json.RawMessage(params)
	return r, err
}

func (e *Engine) ListApprovals(p Principal, state string) ([]Approval, error) {
	if err := mustBe(p, RoleViewer); err != nil {
		return nil, err
	}
	if state != "" && state != "pending" && state != "approved" && state != "rejected" && state != "expired" && state != "cancelled" {
		return nil, refuse(400, "invalid approval state")
	}
	var rows *sql.Rows
	var err error
	if state == "" {
		rows, err = e.db.Query(`SELECT id,run_id,tenant_id,step,reason,state,requested_by,COALESCE(decided_by,''),COALESCE(decided_at,0),
			note,created_at,expires_at FROM approvals WHERE tenant_id=? ORDER BY created_at,id`, p.Tenant)
	} else {
		rows, err = e.db.Query(`SELECT id,run_id,tenant_id,step,reason,state,requested_by,COALESCE(decided_by,''),COALESCE(decided_at,0),
			note,created_at,expires_at FROM approvals WHERE tenant_id=? AND state=? ORDER BY created_at,id`, p.Tenant, state)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Approval{}
	for rows.Next() {
		var a Approval
		if err := rows.Scan(&a.ID, &a.RunID, &a.Tenant, &a.Step, &a.Reason, &a.State, &a.RequestedBy,
			&a.DecidedBy, &a.DecidedAt, &a.Note, &a.CreatedAt, &a.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
