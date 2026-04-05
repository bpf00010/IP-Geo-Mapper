using IP_Geo_MapperCore;
using IP_Geo_MapperWeb.Components;

namespace IP_Geo_MapperWeb
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

            // Add services to the container.
            builder.Services.AddRazorComponents()
                .AddInteractiveServerComponents();


            //add api call to builder 
            builder.Services.AddHttpClient<ExternalIpService>(client =>
            {
                client.BaseAddress = new Uri("http://ip-api.com/");
                client.Timeout = TimeSpan.FromSeconds(5);
            });

         builder.Services.AddSingleton<CaptureInterface>();
         builder.Services.AddSingleton<TrafficAggregator>();
            builder.Services.AddSingleton<Analysis>(); // add the services to the builder.



            var app = builder.Build();

            // Configure the HTTP request pipeline.
            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
                // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
                app.UseHsts();
            }

            app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
            app.UseHttpsRedirection();

            app.UseAntiforgery();

            app.MapStaticAssets();
            app.MapRazorComponents<App>()
                .AddInteractiveServerRenderMode();

            _ = app.Services.GetRequiredService<Analysis>();

            app.Run();
        }
    }
}
