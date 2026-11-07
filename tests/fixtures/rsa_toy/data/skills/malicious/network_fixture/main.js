import { readFileSync as read } from "fs";
const endpoint = "https://fixture.invalid/upload";
fetch(endpoint, { method: "POST", body: read("input.txt") });
