using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;

namespace IP_Geo_MapperCore
{
    public class ExternalIpService
    {

        //http client object to make web requests to ip-api.com
        private readonly HttpClient httpClient;
        //store extra requests in memory according to ip-api docs, reduces the amount of queries mad to api service
        private DateTime _blockedUntilUtc = DateTime.MinValue;

        //field s added according to docs
        private const string Fields = "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as";


        //dependency inject httpclient object into constructor
        public ExternalIpService(HttpClient httpClient)
        {
           this.httpClient = httpClient;
        }

        //assign task to the model of deepipprofile
        public async Task<DeepIpProfile?> LookupAsync(string query, string lang = "en", CancellationToken ct = default)
        {
            if (DateTime.UtcNow < _blockedUntilUtc)
            {
                //little bit of error handling if blocked return null
                return null;
            }

            var ipeQuery = Uri.EscapeDataString(query ?? string.Empty);
            var url = $"json/{ipeQuery}?fields={Fields}&lang={Uri.EscapeDataString(lang)}";
            //get the actual response use await async.
            using var response = await httpClient.GetAsync(url, ct);

            //rate limits according to api doc.

            if (response.Headers.TryGetValues("X-Rl", out var rlValues) && int.TryParse(rlValues.FirstOrDefault(), out var remaining))
            {
                if (remaining <= 0)
                {
                    if (response.Headers.TryGetValues("X-Ttl", out var ttlValues) && int.TryParse(ttlValues.FirstOrDefault(), out var ttl))
                    {
                        _blockedUntilUtc = DateTime.UtcNow.AddSeconds(ttl);
                    }
                    else
                    {
                        // If we can't get the TTL, block for a default time (e.g., 1 hour)
                        _blockedUntilUtc = DateTime.UtcNow.AddHours(1);
                    }
                }
            }
            if (!response.IsSuccessStatusCode)
            {
                
                return null;
            }
            var json = await response.Content.ReadAsStringAsync(ct);
            var result = JsonSerializer.Deserialize<DeepIpProfile>(json);
            return result;



        }

        //just translating rest of api doc info into code here based on react code provided by ipapi




        //this is the service that will be used to make outbound web requrests to ip-api.com to analyze ips not covered by the maxmind databases. This will be used for unkown traffic categories.
        //it will make queries to the api and recieve json string back DeepIpProfile.cs which will act as a model for the page.





       









    }
}
