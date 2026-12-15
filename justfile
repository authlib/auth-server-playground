set positional-arguments

# Run the OpenID Foundation conformance plans on a local suite.
conformance *args:
    conformance/run.sh "$@"

# Run the plans on a remote suite. See conformance/README.md.
conformance-remote *args:
    conformance/run.sh --remote "$@"
