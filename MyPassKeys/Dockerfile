FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled AS base
USER $APP_UID
WORKDIR /app
EXPOSE 8080
EXPOSE 8081

FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
COPY ["MyPassKeys/MyPassKeys.csproj", "MyPassKeys/"]
COPY ["MyPassKeys.Core/MyPassKeys.Core.csproj", "MyPassKeys.Core/"]
COPY ["MyPassKeys.Data.Marten/MyPassKeys.Data.Marten.csproj", "MyPassKeys.Data.Marten/"]
COPY ["global.json", "./"]
RUN dotnet restore "MyPassKeys/MyPassKeys.csproj"
COPY . .
WORKDIR "/src/MyPassKeys"
RUN dotnet build "./MyPassKeys.csproj" -c $BUILD_CONFIGURATION -o /app/build

FROM build AS publish
ARG BUILD_CONFIGURATION=Release
RUN dotnet publish "./MyPassKeys.csproj" -c $BUILD_CONFIGURATION -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENTRYPOINT ["dotnet", "MyPassKeys.dll"]
