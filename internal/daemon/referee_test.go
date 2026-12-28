// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"testing"

	"github.com/Sacura1/samewire/internal/virtax"
)

func TestReferee(t *testing.T) {
	for _, is := range []struct {
		api     string
		workers []string
		want    bool
	}{
		{"10.9.0.3", []string{"10.9.0.1", "10.9.0.2"}, true},
		{"https://10.9.0.3:7400/", []string{"10.9.0.1", "10.9.0.2"}, true},
		{"10.9.0.1", []string{"10.9.0.1", "10.9.0.2"}, false},
		{"http://10.9.0.2:7400", []string{"10.9.0.1", "10.9.0.2"}, false},
		{"127.0.0.1:7400", []string{"10.9.0.1", "10.9.0.2"}, false},
		{"10.9.0.1,10.9.0.2,10.9.0.3", []string{"10.9.0.1", "10.9.0.2"}, true},
		{"10.9.0.1,10.9.0.3", []string{"10.9.0.1", "10.9.0.2"}, false},
		{"", []string{"10.9.0.1", "10.9.0.2"}, false},
	} {
		if got := hasReferee(t.Context(), virtax.API{Env: []string{"VIRTAX_API=" + is.api}}, is.workers...); got != is.want {
			t.Errorf("%q with %v: %v", is.api, is.workers, got)
		}
	}
	if hasReferee(t.Context(), virtax.API{Env: []string{"VIRTAX_API=10.9.0.3", "SAMEWIRE_REFEREE=off"}}, "10.9.0.1", "10.9.0.2") {
		t.Error("it is off")
	}
}
