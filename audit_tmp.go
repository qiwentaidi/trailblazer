package main

import (
  "encoding/json"
  "fmt"
  "os"
  "sort"
  "strings"
  "github.com/qiwentaidi/trailblazer/pkg/sdk"
)

type out struct {
  Err string `json:"err,omitempty"`
  Store int `json:"store"`
  Runtime int `json:"runtime"`
  JS int `json:"jsResources"`
  Blueprints int `json:"blueprints"`
  Specs int `json:"operationSpecs"`
  Roots []string `json:"roots"`
  StoreItems []any `json:"storeItems"`
  BlueprintItems []any `json:"blueprintItems"`
  SpecItems []any `json:"specItems"`
  RuntimeItems []any `json:"runtimeItems"`
  JSItems []any `json:"jsItems"`
}
func main() {
  assets, err := sdk.CrawlAPIAssets("https://www.nebulaigc.cn/", &sdk.APICrawlOptions{RuntimeTimeout: 45_000_000_000, MaxJSResources: 512})
  if err != nil { fmt.Printf("crawl returned err: %v\n", err) }
  if assets == nil { json.NewEncoder(os.Stdout).Encode(out{Err:fmt.Sprint(err)}); return }
  result := out{Store:assets.Store.Len(), Runtime:len(assets.RuntimeRecords), JS:len(assets.JSResources), Blueprints:len(assets.RequestBlueprints), Specs:len(assets.OperationSpecs), Roots:assets.APIRootCandidates}
  for _, c := range assets.Store.List() { result.StoreItems=append(result.StoreItems, map[string]any{"method":c.Method,"path":c.PathTemplate,"auth":c.Auth.Mode,"evidence":c.Evidence,"params":len(c.Parameters)}) }
  for _, b := range assets.RequestBlueprints { result.BlueprintItems=append(result.BlueprintItems, map[string]any{"method":b.Method,"path":b.Path,"source":b.Source,"confidence":b.Confidence}) }
  for _, s := range assets.OperationSpecs { result.SpecItems=append(result.SpecItems, map[string]any{"method":s.Method,"path":s.PathTemplate,"source":s.Source}) }
  for _, r := range assets.RuntimeRecords { result.RuntimeItems=append(result.RuntimeItems, map[string]any{"method":r.Method,"url":r.URL,"resourceType":r.ResourceType,"status":r.ResponseCode,"page":r.PageURL}) }
  for _, j := range assets.JSResources { result.JSItems=append(result.JSItems, map[string]any{"url":j.URL,"bytes":len(j.Content)}) }
  sort.Slice(result.StoreItems,func(i,j int)bool{return fmt.Sprint(result.StoreItems[i])<fmt.Sprint(result.StoreItems[j])})
  enc:=json.NewEncoder(os.Stdout); enc.SetIndent("","  "); enc.Encode(result)
  _ = strings.TrimSpace
}
