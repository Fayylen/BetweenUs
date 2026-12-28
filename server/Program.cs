using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using System.Net.Security;
var root=AppContext.BaseDirectory;var privateDir=Path.Combine(root,"private");Directory.CreateDirectory(privateDir);
if(OperatingSystem.IsWindows()){
 var sid=WindowsIdentity.GetCurrent().User!.Value;var psi=new ProcessStartInfo("icacls.exe"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
 foreach(var a in new[]{privateDir,"/inheritance:r","/grant:r",$"*{sid}:(OI)(CI)F","*S-1-5-18:(OI)(CI)F"})psi.ArgumentList.Add(a);
 using var p=Process.Start(psi)!;p.WaitForExit();if(p.ExitCode!=0)throw new Exception("Cannot protect private directory ACL");
}
var jsonOptions=new JsonSerializerOptions{WriteIndented=true};var statePath=Path.Combine(privateDir,"state.json");
if(!File.Exists(statePath))File.WriteAllText(statePath,JsonSerializer.Serialize(new State(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)))));
var state=JsonSerializer.Deserialize<State>(File.ReadAllText(statePath))!;var partnerPath=Path.Combine(privateDir,"partner-token.json");
if(!File.Exists(partnerPath))File.WriteAllText(partnerPath,JsonSerializer.Serialize(new {token=Convert.ToHexString(RandomNumberGenerator.GetBytes(32))}));
var partnerToken=JsonDocument.Parse(File.ReadAllText(partnerPath)).RootElement.GetProperty("token").GetString()!;var certPath=Path.Combine(privateDir,"server.pfx");
if(!File.Exists(certPath)){
 using var rsa=RSA.Create(3072);var req=new CertificateRequest("CN=Phone Direct",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
 req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
 req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},false));var san=new SubjectAlternativeNameBuilder();san.AddDnsName("localhost");req.CertificateExtensions.Add(san.Build());
 using var created=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddYears(5));File.WriteAllBytes(certPath,created.Export(X509ContentType.Pfx,state.Password));
}
using var cert=new X509Certificate2(certPath,state.Password);var configPath=Path.Combine(root,"settings.json");
if(!File.Exists(configPath))File.WriteAllText(configPath,JsonSerializer.Serialize(new Config(Environment.GetEnvironmentVariable("PHONE_PUBLIC_HOST") ?? "localhost",8443,Path.Combine(root,"Uploads")),jsonOptions));
var config=JsonSerializer.Deserialize<Config>(File.ReadAllText(configPath))!;if(config.Port<1024||config.Port>65535)throw new Exception("Invalid port");
File.WriteAllText(Path.Combine(privateDir,"phone-pairing.json"),JsonSerializer.Serialize(new {version=1,host=config.PublicHost,port=config.Port,token=state.Token,pin=Convert.ToHexString(SHA256.HashData(cert.RawData)),role="owner"},jsonOptions));
var roomDir=Path.Combine(privateDir,"room");Directory.CreateDirectory(roomDir);var indexPath=Path.Combine(roomDir,"current.json");
var room=File.Exists(indexPath)?JsonSerializer.Deserialize<Room>(File.ReadAllText(indexPath))!:new Room(0,null);
void Persist(Room value){var tmp=indexPath+".tmp";File.WriteAllText(tmp,JsonSerializer.Serialize(value));File.Move(tmp,indexPath,true);}
void RemoveBlob(string? id){if(id!=null)try{File.Delete(Path.Combine(roomDir,id+".blob"));}catch(IOException){} }
foreach(var f in Directory.EnumerateFiles(roomDir,"*.partial"))File.Delete(f);
foreach(var f in Directory.EnumerateFiles(roomDir,"*.blob"))if(Path.GetFileNameWithoutExtension(f)!=room.Current?.Id)File.Delete(f);
var gate=new SemaphoreSlim(1,1);var builder=WebApplication.CreateBuilder(args);builder.Logging.ClearProviders();builder.Logging.AddSimpleConsole(o=>o.SingleLine=true);
var allowPath=Path.Combine(privateDir,"client-allowlist.json");
if(!File.Exists(allowPath))throw new Exception("mTLS allowlist missing. Server refuses to start without client-certificate protection.");
var clients=JsonSerializer.Deserialize<Dictionary<string,string>>(File.ReadAllText(allowPath))!.ToDictionary(k=>k.Key.ToUpperInvariant(),v=>v.Value,StringComparer.Ordinal);
if(clients.Count!=2||clients.Values.Count(v=>v=="owner")!=1||clients.Values.Count(v=>v=="partner")!=1||clients.Keys.Any(k=>k.Length!=64||!k.All(Uri.IsHexDigit)))throw new Exception("Exactly two pinned client identities are required");
string? CertificateRole(X509Certificate2? c){
 if(c==null||DateTime.UtcNow<c.NotBefore.ToUniversalTime()||DateTime.UtcNow>c.NotAfter.ToUniversalTime())return null;
 if(!c.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e=>e.EnhancedKeyUsages.Cast<Oid>().Any(o=>o.Value=="1.3.6.1.5.5.7.3.2")))return null;
 if(!c.Extensions.OfType<X509KeyUsageExtension>().Any(e=>(e.KeyUsages&X509KeyUsageFlags.DigitalSignature)!=0))return null;
 return clients.GetValueOrDefault(Convert.ToHexString(SHA256.HashData(c.RawData)));
}
string ClientPartition(HttpContext ctx)=>CertificateRole(ctx.Connection.ClientCertificate)??"untrusted";
const long limit=20L*1024*1024*1024;
builder.WebHost.ConfigureKestrel(o=>{
 o.Limits.MaxRequestBodySize=limit;o.Limits.MaxConcurrentConnections=32;o.Limits.RequestHeadersTimeout=TimeSpan.FromSeconds(10);o.Limits.KeepAliveTimeout=TimeSpan.FromSeconds(30);o.Limits.Http2.MaxStreamsPerConnection=8;
 o.ListenAnyIP(config.Port,l=>l.UseHttps(https=>{https.ServerCertificate=cert;https.ClientCertificateMode=ClientCertificateMode.RequireCertificate;https.CheckCertificateRevocation=false;https.HandshakeTimeout=TimeSpan.FromSeconds(10);https.ClientCertificateValidation=(client,chain,errors)=>CertificateRole(client)!=null;}));
});
// Bounded partitions: only the two pinned identities, never arbitrary internet IP addresses.
builder.Services.AddRateLimiter(o=>{
 o.RejectionStatusCode=429;
 o.GlobalLimiter=PartitionedRateLimiter.CreateChained<HttpContext>(
  PartitionedRateLimiter.Create<HttpContext,string>(_=>RateLimitPartition.GetConcurrencyLimiter("all",_=>new ConcurrencyLimiterOptions{PermitLimit=8,QueueLimit=0})),
  PartitionedRateLimiter.Create<HttpContext,string>(ctx=>RateLimitPartition.GetConcurrencyLimiter(ClientPartition(ctx),_=>new ConcurrencyLimiterOptions{PermitLimit=3,QueueLimit=0})),
  PartitionedRateLimiter.Create<HttpContext,string>(ctx=>RateLimitPartition.GetTokenBucketLimiter(ClientPartition(ctx),_=>new TokenBucketRateLimiterOptions{TokenLimit=30,TokensPerPeriod=5,ReplenishmentPeriod=TimeSpan.FromSeconds(5),AutoReplenishment=true,QueueLimit=0})));
 o.AddPolicy("writes",ctx=>RateLimitPartition.GetTokenBucketLimiter(ClientPartition(ctx),_=>new TokenBucketRateLimiterOptions{TokenLimit=6,TokensPerPeriod=1,ReplenishmentPeriod=TimeSpan.FromSeconds(10),AutoReplenishment=true,QueueLimit=0}));
 o.OnRejected=async(rejected,cancellation)=>{var seconds=rejected.Lease.TryGetMetadata(MetadataName.RetryAfter,out var retry)?Math.Max(1,(int)Math.Ceiling(retry.TotalSeconds)):2;rejected.HttpContext.Response.Headers.RetryAfter=seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);await rejected.HttpContext.Response.WriteAsJsonAsync(new{error="rate_limit",retryAfterSeconds=seconds},cancellation);};
});
var app=builder.Build();app.UseRouting();app.UseRateLimiter();
bool Match(string value,string expected)=>CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(value),Encoding.UTF8.GetBytes("Bearer "+expected));
app.Use(async(ctx,next)=>{ctx.Response.Headers.CacheControl="no-store, private";ctx.Response.Headers["X-Content-Type-Options"]="nosniff";var certRole=CertificateRole(ctx.Connection.ClientCertificate);if(certRole==null){ctx.Response.StatusCode=403;return;}var auth=ctx.Request.Headers.Authorization.ToString();var role=Match(auth,state.Token)?"owner":Match(auth,partnerToken)?"partner":null;if(role==null){ctx.Response.StatusCode=401;return;}if(role!=certRole){ctx.Response.StatusCode=403;return;}ctx.Items["role"]=role;await next(ctx);});
app.MapGet("/api/health",(HttpContext ctx)=>Results.Json(new {status="ok",protocol=3,mtls=true,role=ctx.Items["role"]}));
app.MapGet("/api/invite",(HttpContext ctx)=>ctx.Items["role"]?.ToString()=="owner"?Results.Json(new {token=partnerToken}):Results.StatusCode(403));
app.MapGet("/api/current",async()=>{await gate.WaitAsync();try{return Results.Json(new {revision=room.Revision,current=room.Current});}finally{gate.Release();}});
app.MapDelete("/api/current",async(HttpContext ctx)=>{var op=ctx.Request.Headers["X-Delete-Id"].ToString();if(!Guid.TryParseExact(op,"N",out _))return Results.BadRequest(new {error="delete operation id required"});op=ctx.Items["role"]+":"+op;await gate.WaitAsync();try{if(room.DeleteIds?.Contains(op)==true)return Results.Json(new {deleted=true,revision=room.Revision});var old=room.Current?.Id;var next=new Room(room.Revision+1,null,(room.DeleteIds??[]).Append(op).ToArray());Persist(next);room=next;RemoveBlob(old);return Results.Json(new {deleted=true,revision=room.Revision});}finally{gate.Release();}}).RequireRateLimiting("writes");
app.MapGet("/api/media/{id}",async(string id)=>{await gate.WaitAsync();try{if(room.Current?.Id!=id)return Results.NotFound();var stream=new FileStream(Path.Combine(roomDir,id+".blob"),FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete,1024*1024,FileOptions.Asynchronous);return Results.File(stream,"application/octet-stream",enableRangeProcessing:false);}finally{gate.Release();}});
app.MapPost("/api/upload",()=>Results.StatusCode(410));
app.MapPost("/api/room",async(HttpContext ctx)=>{
 if(!long.TryParse(ctx.Request.Headers["X-Room-Revision"],out var revision))return Results.BadRequest(new {error="revision required"});
 await gate.WaitAsync(ctx.RequestAborted);try{if(room.Revision!=revision)return Results.Conflict(new {error="room changed"});}finally{gate.Release();}
 var id=Guid.NewGuid().ToString("N");var temp=Path.Combine(roomDir,id+".partial");var final=Path.Combine(roomDir,id+".blob");long count=0;
 try{
  using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
  await using(var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,1024*1024,FileOptions.Asynchronous)){
   var buffer=new byte[1024*1024];int n;var prefix=new byte[4];int prefixCount=0;
   while((n=await ctx.Request.Body.ReadAsync(buffer,ctx.RequestAborted))>0){count+=n;if(count>limit)return Results.StatusCode(413);if(prefixCount<4){var take=Math.Min(4-prefixCount,n);Array.Copy(buffer,0,prefix,prefixCount,take);prefixCount+=take;}if(prefixCount==4&&!prefix.AsSpan().SequenceEqual("PD2F"u8))return Results.BadRequest(new {error="encrypted format required"});hash.AppendData(buffer,0,n);await output.WriteAsync(buffer.AsMemory(0,n),ctx.RequestAborted);}await output.FlushAsync(ctx.RequestAborted);
  }
  if(count<84)return Results.BadRequest(new {error="incomplete envelope"});var sum=Convert.ToHexString(hash.GetHashAndReset());
  await gate.WaitAsync(ctx.RequestAborted);try{
   if(room.Revision!=revision)return Results.Conflict(new {error="room changed during upload"});var old=room.Current?.Id;File.Move(temp,final);
   var item=new Media(id,count,sum,DateTimeOffset.UtcNow,ctx.Items["role"]!.ToString()!);var next=new Room(room.Revision+1,item,room.DeleteIds);try{Persist(next);}catch{RemoveBlob(id);throw;}room=next;RemoveBlob(old);
   return Results.Json(new {id,bytes=count,sha256=sum,revision=room.Revision});
  }finally{gate.Release();}
 }finally{if(File.Exists(temp))File.Delete(temp);}
}).RequireRateLimiting("writes");
Console.WriteLine($"Between Us v3: mandatory mTLS HTTPS {config.Port}. Encrypted room: private/room. Server process does not use a room decryption key.");await app.RunAsync();
record State(string Token,string Password);
record Config(string PublicHost,int Port,string UploadDirectory);
record Room(long Revision,Media? Current,string[]? DeleteIds=null);
record Media(string Id,long Bytes,string Sha256,DateTimeOffset UpdatedAt,string By);
