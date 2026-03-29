using IP_Geo_MapperCore;
using System;
namespace IP_Geo_MapperConsoleTest
{
    public class Program
    {
        static void Main(string[] args)
        {
            var captureInterface = new CaptureInterface();
            captureInterface.ListInterfaces();
        }
    }
}
