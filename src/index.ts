import { Cloudflare } from 'cloudflare';
import { parse as yamlParse } from "yaml";
import { promises as fsp } from "fs";



let cfConfigContent: string;

const cf = new Cloudflare({
  apiToken: process.env.CLOUDFLARE_API_TOKEN
});


interface WAFRules {
  // Define the structure of your WAF rules here
  // This is just an example, adjust according to your actual structure
  cloudflare_waf_rules: Array<{
    zone_id: string;
    rules: Array<{
      rule_name: string;
      expression: string;
      action: {
        type: string;
        parameters?: any;
      };
    }>;
  }>;
}


async function main() {

  try {

    // const zones = await cf.zones.list();
    // console.log(zones);
  


    console.log("Attempting to read YAML file...");
    cfConfigContent = await fsp.readFile("waf_settings.yaml", {
      encoding: "utf8",
    });
    console.log("YAML file read successfully.");

    console.log("Raw YAML content:");
    console.log(cfConfigContent);

    console.log("Parsing YAML content...");
    const config = yamlParse(cfConfigContent) as WAFRules;
    
    console.log("Parsed YAML content:");
    console.log(JSON.stringify(config, null, 2));

  } catch (error: any) {
    console.error(`An error occurred: ${error.message}`);
    if (error.stack) {
      console.error("Stack trace:", error.stack);
    }
  }
}

main().catch((error) => {
  console.error("Unhandled error in main():", error);
});
