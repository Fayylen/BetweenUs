using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;

var root = AppContext.BaseDirectory;
var privateDir = Path.Combine(root, "private");
Directory.CreateDirectory(privateDir);
if (OperatingSystem.IsWindows())
{
    var sid = WindowsIdentity.GetCurrent().User!.Value;
    var psi = new ProcessStartInfo("icacls.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
    foreach(var a in new[]{privateDir,"/inheritance:r","/grant:r",$"*{sid}:(OI)(CI)F","*S-1-5-18:(OI)(CI)F"}) psi.ArgumentList.Add(a);
    using var p = Process.Start(psi)!; p.WaitForExit();
    if(p.ExitCode != 0) throw new Exception("Cannot protect private directory ACL");
}
var statePath = Path.Combine(privateDir,"state.json");
State state;
if(File.Exists(statePath)) state = JsonSerializer.Deserialize<State>(File.ReadAllText(statePath))!;
else
{
    state = new(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
    File.WriteAllText(statePath,JsonSerializer.Serialize(state));
}
var certPath = Path.Combine(privateDir,"server.pfx");
if(!File.Exists(certPath))
{
    using var rsa = RSA.Create(3072);
    var req = new CertificateRequest("CN=Phone Direct",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,true));
    var usages = new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") };
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages,false));
    using var created = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddYears(5));
    File.WriteAllBytes(certPath,created.Export(X509ContentType.Pfx,state.Password));
}
using var cert = new X509Certificate2(certPath,state.Password);
var configPath = Path.Combine(root,"settings.json");
if(!File.Exists(configPath)) File.WriteAllText(configPath,JsonSerializer.Serialize(new Config(Environment.GetEnvironmentVariable("PHONE_PUBLIC_HOST") ?? "localhost",8443,Path.Combine(root,"Uploads")),new JsonSerializerOptions{WriteIndented=true}));
var config = JsonSerializer.Deserialize<Config>(File.ReadAllText(configPath))!;
if(config.Port < 1024 || config.Port > 65535) throw new Exception("Port must be 1024..65535");
Directory.CreateDirectory(config.UploadDirectory);
var pairing = new { version=1, host=config.PublicHost, port=config.Port, token=state.Token, pin=Convert.ToHexString(SHA256.HashData(cert.RawData)) };
File.WriteAllText(Path.Combine(privateDir,"phone-pairing.json"),JsonSerializer.Serialize(pairing,new JsonSerializerOptions{WriteIndented=true}));
var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o=>o.SingleLine=true);
const long limit = 20L*1024*1024*1024;
builder.WebHost.ConfigureKestrel(o=>{
    o.Limits.MaxRequestBodySize=limit;
    o.Limits.MaxConcurrentConnections=32;
    o.Limits.RequestHeadersTimeout=TimeSpan.FromSeconds(15);
    o.ListenAnyIP(config.Port,l=>l.UseHttps(cert));
});
builder.Services.AddRateLimiter(o=>o.GlobalLimiter=PartitionedRateLimiter.Create<HttpContext,string>(_=>RateLimitPartition.GetConcurrencyLimiter("all",_=>new ConcurrencyLimiterOptions{PermitLimit=4,QueueLimit=0})));
var app=builder.Build();
app.UseRateLimiter();
app.Use(async(ctx,next)=>{
    var supplied=Encoding.UTF8.GetBytes(ctx.Request.Headers.Authorization.ToString());
    var expected=Encoding.UTF8.GetBytes("Bearer "+state.Token);
    if(!CryptographicOperations.FixedTimeEquals(supplied,expected)){ctx.Response.StatusCode=401;return;}
    await next(ctx);
});
app.MapGet("/api/health",()=>Results.Json(new {status="ok",protocol=1}));
app.MapPost("/api/upload",async(HttpContext ctx)=>{
    var name=ctx.Request.Query["name"].ToString();
    name=Path.GetFileName(name.Replace('\\','/'));
    foreach(var ch in Path.GetInvalidFileNameChars()) name=name.Replace(ch,'_');
    if(string.IsNullOrWhiteSpace(name)) name="file";
    if(name.Length>120) name=name[..120];
    var id=Guid.NewGuid().ToString("N");
    var finalName=$"{DateTime.UtcNow:yyyyMMdd_HHmmss}_{id}_{name}";
    var temp=Path.Combine(config.UploadDirectory,id+".partial");
    var final=Path.Combine(config.UploadDirectory,finalName);
    long count=0;
    try {
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using(var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,1024*1024,FileOptions.Asynchronous)){
            var buffer=new byte[1024*1024];
            int n;
            while((n=await ctx.Request.Body.ReadAsync(buffer,ctx.RequestAborted))>0){
                count+=n;
                if(count>limit){ctx.Response.StatusCode=413;return;}
                hash.AppendData(buffer,0,n);
                await output.WriteAsync(buffer.AsMemory(0,n),ctx.RequestAborted);
            }
            await output.FlushAsync(ctx.RequestAborted);
        }
        if(count==0) return;
        File.Move(temp,final);
        await ctx.Response.WriteAsJsonAsync(new {name=finalName,bytes=count,sha256=Convert.ToHexString(hash.GetHashAndReset())},ctx.RequestAborted);
        Console.WriteLine($"Saved {count} bytes: {finalName}");
    } finally {if(File.Exists(temp)) File.Delete(temp);}
});
Console.WriteLine($"Phone Direct HTTPS port {config.Port}. Files: {config.UploadDirectory}");
Console.WriteLine("Pairing file: private\\phone-pairing.json (secret; transfer over USB, do not share)");
await app.RunAsync();
record State(string Token,string Password);
record Config(string PublicHost,int Port,string UploadDirectory);
