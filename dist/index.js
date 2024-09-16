"use strict";
var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
Object.defineProperty(exports, "__esModule", { value: true });
const cloudflare_1 = require("cloudflare");
const yaml_1 = require("yaml");
const fs_1 = require("fs");
let cfConfigContent;
const cf = new cloudflare_1.Cloudflare({
    apiToken: process.env.CLOUDFLARE_API_TOKEN
});
function main() {
    return __awaiter(this, void 0, void 0, function* () {
        try {
            // const zones = await cf.zones.list();
            // console.log(zones);
            console.log("Attempting to read YAML file...");
            cfConfigContent = yield fs_1.promises.readFile("waf_settings.yaml", {
                encoding: "utf8",
            });
            console.log("YAML file read successfully.");
            console.log("Raw YAML content:");
            console.log(cfConfigContent);
            console.log("Parsing YAML content...");
            const config = (0, yaml_1.parse)(cfConfigContent);
            console.log("Parsed YAML content:");
            console.log(JSON.stringify(config, null, 2));
        }
        catch (error) {
            console.error(`An error occurred: ${error.message}`);
            if (error.stack) {
                console.error("Stack trace:", error.stack);
            }
        }
    });
}
main().catch((error) => {
    console.error("Unhandled error in main():", error);
});
