package audit

// The values of krateo.audit.time_source (v0.32.0): where the time of a step
// of a grant's life comes from.
const (
	// TimeSourceStored: the time of the step stands on the object.
	TimeSourceStored = "stored"
	// TimeSourceObserved: the controller saw the step, at most two minutes
	// after its last reading without it, and stored that time on the object.
	TimeSourceObserved = "observed"
	// TimeSourceUnknown: the program cannot say when the step happened. The
	// record has no Timestamp, only the observed time.
	TimeSourceUnknown = "unknown"
)

// GrantStepActions are the controller writer's actions that carry a step of a
// grant's life (see grant.go): krateo.audit.time_source is required on them.
var GrantStepActions = []string{ActionGrantRequest, ActionGrantApprove, ActionGrantDeny, ActionGrantRevoke, ActionGrantExpire}

// stepTime reports whether the writer's Event.Time is the record's Timestamp
// because of its TimeSource: the controller writer with stored or observed.
func stepTime(w Writer, source string) bool {
	return w == WriterController && (source == TimeSourceStored || source == TimeSourceObserved)
}
