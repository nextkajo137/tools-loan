const fs = require("fs");
const path = require("path");
const Database = require("better-sqlite3");

const dbFile = path.join(__dirname, "data.sqlite");
const db = new Database(dbFile);

// init schema
const schemaPath = path.join(__dirname, "schema.sql");
const schema = fs.readFileSync(schemaPath, "utf8");
db.exec(schema);

module.exports = db;