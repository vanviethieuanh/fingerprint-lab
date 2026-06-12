package report

type Report struct {
	ObservationID string  `json:"observation_id"`
	BestMatch     *Match  `json:"best_match,omitempty"`
	RankedMatches []Match `json:"ranked_matches"`
	Issues        []Issue `json:"issues"`
}

type Match struct {
	ProfileID      string `json:"profile_id"`
	Label          string `json:"label"`
	Similarity     int    `json:"similarity"`
	TLSSimilarity  int    `json:"tls_similarity"`
	HTTPSimilarity int    `json:"http_similarity"`
}

type Issue struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	Field    string `json:"field"`
	Expected any    `json:"expected,omitempty"`
	Actual   any    `json:"actual,omitempty"`
	Message  string `json:"message"`
}
