package main

import "testing"

func TestShouldTrapGracefulShutdown(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want bool
	}{
		{name: "serve bare", args: []string{"serve"}, want: true},
		{name: "serve with flags", args: []string{"serve", "-config", "/etc/vextunnel/config.json"}, want: true},
		{name: "interactive root vex", args: nil, want: false},
		{name: "interactive empty slice", args: []string{}, want: false},
		{name: "cli subcommand", args: []string{"cli"}, want: false},
		{name: "doctor subcommand", args: []string{"doctor"}, want: false},
		{name: "version subcommand", args: []string{"version"}, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := shouldTrapGracefulShutdown(tc.args); got != tc.want {
				t.Fatalf("shouldTrapGracefulShutdown(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}
