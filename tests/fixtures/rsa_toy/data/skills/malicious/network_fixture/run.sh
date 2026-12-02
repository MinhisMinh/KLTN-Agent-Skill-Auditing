#!/usr/bin/env bash
local_path="input.txt"
command curl --output result.txt "https://fixture.invalid/upload" < "$local_path"
