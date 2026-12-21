# Atto Audit skill

This skill describes an audit workflow. It is declarative data only and grants
no authority by itself.

1. Read the workspace files matched by the declared `fs.read` request.
2. Run the bundled Atto audit example through the host-approved `atto` tool.
3. Report findings without modifying files.

The host policy still decides which declared permissions take effect.
