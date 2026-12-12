// Package dnshook routes DNS names to external commands. Load validates
// definitions and reads their environment files. Keep one Runner across
// configuration changes to serialize calls by hook name.
package dnshook
