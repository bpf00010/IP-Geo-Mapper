using System;
using System.Collections.Generic;
using System.Text;

namespace IP_Geo_MapperCore
{
    public class ExternalIpService
    {

        //this is the service that will be used to make outbound web requrests to ip-api.com to analyze ips not covered by the maxmind databases. This will be used for unkown traffic categories.
        //it will make queries to the api and recieve json string back DeepIpProfile.cs which will act as a model for the page.





        //to make the call its pretty simple.


        // var response = await httpClient.GetAsync($"http://ip-api.com/json/{ipAddress}");
        // var json = await response.Content.ReadAsStringAsync();
        // var ipProfile = JsonSerializer.Deserialize<DeepIpProfile>(json);









    }
}
